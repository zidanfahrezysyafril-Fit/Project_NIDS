"""Superadmin portal authentication, governance, cross-tenant oversight, and system routes."""

import json
import os
from datetime import datetime, timedelta
from flask import Blueprint, Response, current_app, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user

from config import Config
from models import AdminAuditLog, Alert, RetrainLog, TrainingDataset, User, Website, db
from services.assistant_service import SecurityAssistantService
from services.live_sniffer import live_sniffer
from services.self_defense import record_failed_login
from services.telegram_service import TelegramService
from utils.auth import log_admin_action, superadmin_required

superadmin_bp = Blueprint('superadmin', __name__, url_prefix='/superadmin')


@superadmin_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Dedicated Superadmin authentication portal (isolated from standard /login)."""
    if current_user.is_authenticated and getattr(current_user, 'is_superadmin', False):
        return redirect(url_for('superadmin.overview'))

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = User.query.filter(User.email.ilike(email)).first() if email else None

        if not user or not user.check_password(password):
            log_admin_action(
                'SUPERADMIN_LOGIN_FAILED',
                target_type='User',
                target_id=user.id if user else '',
                details=f'Percobaan login gagal pada portal Superadmin untuk email: {email}'
            )
            record_failed_login(current_app._get_current_object(), 'Superadmin', email=email)
            flash('Kredensial Superadmin tidak valid.', 'danger')
            return redirect(url_for('superadmin.login'))

        if not user.is_superadmin:
            log_admin_action(
                'SUPERADMIN_LOGIN_UNAUTHORIZED',
                target_type='User',
                target_id=user.id,
                details=f'Akun non-superadmin ({user.role}) mencoba login di portal Superadmin: {email}',
                actor=user
            )
            record_failed_login(current_app._get_current_object(), 'Superadmin Unauthorized', email=email)
            flash('Akses ditolak: akun Anda bukan Superadmin. Gunakan halaman login pengguna standar.', 'danger')
            return redirect(url_for('superadmin.login'))

        if not user.is_active_account:
            log_admin_action(
                'SUPERADMIN_LOGIN_SUSPENDED',
                target_type='User',
                target_id=user.id,
                details=f'Akun Superadmin ditangguhkan mencoba login: {email}',
                actor=user
            )
            flash('Akun Superadmin ini sedang ditangguhkan.', 'danger')
            return redirect(url_for('superadmin.login'))

        if current_user.is_authenticated:
            logout_user()

        session.pop('last_website_id', None)
        login_user(user, remember=True)
        log_admin_action(
            'SUPERADMIN_LOGIN_SUCCESS',
            target_type='User',
            target_id=user.id,
            details=f'Login berhasil ke portal Superadmin ({user.email})',
            actor=user
        )
        flash(f'Selamat datang di Command Center, {user.full_name or user.email}.', 'success')
        return redirect(url_for('superadmin.overview'))

    active_analyst = None
    if current_user.is_authenticated and not getattr(current_user, 'is_superadmin', False):
        active_analyst = current_user.email

    return render_template('superadmin/login.html', active_analyst=active_analyst)


@superadmin_bp.route('/')
@superadmin_bp.route('/overview')
@superadmin_required
def overview():
    """Global platform overview for Superadmin."""
    from detectors.cicids_flow_detector import flow_detector

    seen_web_id = int(session.get('sa_websites_seen_alert_id', 0) or 0)
    cutoff_5m = datetime.utcnow() - timedelta(minutes=5)
    # Pulihkan status website yang sudah tidak menerima serangan dalam 5 menit terakhir
    for s_stale in Website.query.filter_by(status='Serangan Aktif').all():
        if not Alert.query.filter(Alert.website_id == s_stale.id, Alert.created_at >= cutoff_5m).first():
            s_stale.status = 'Terhubung' if s_stale.last_ping_at else 'Menunggu Konektor'
            db.session.commit()

    unread_attack_sites = (
        db.session.query(db.func.count(db.func.distinct(Alert.website_id)))
        .filter(Alert.id > seen_web_id, Alert.created_at >= cutoff_5m)
        .scalar()
        or 0
    )

    stats = {
        'total_users': User.query.count(),
        'analyst_users': User.query.filter_by(role='analyst').count(),
        'superadmin_users': User.query.filter_by(role='superadmin').count(),
        'suspended_users': User.query.filter_by(is_active_account=False).count(),
        'total_websites': Website.query.count(),
        'connected_websites': Website.query.filter_by(status='Terhubung').count(),
        'attack_websites': Website.query.filter_by(status='Serangan Aktif').count(),
        'unread_attack_websites': unread_attack_sites,
        'suspended_websites': Website.query.filter_by(is_suspended=True).count(),
        'total_alerts': Alert.query.count(),
        'critical_alerts': Alert.query.filter_by(severity='Kritis').count(),
        'ai_calls_today': db.session.query(db.func.coalesce(db.func.sum(User.llm_questions_today), 0)).scalar() or 0,
    }

    recent_alerts = Alert.query.order_by(Alert.created_at.desc()).limit(50).all()
    recent_audits = AdminAuditLog.query.order_by(AdminAuditLog.created_at.desc()).limit(25).all()

    return render_template(
        'superadmin/overview.html',
        stats=stats,
        recent_alerts=recent_alerts,
        recent_audits=recent_audits,
        sniffer_running=live_sniffer.is_running,
        sniffer_stats=live_sniffer.stats,
        xgb_loaded=flow_detector.xgb_model is not None,
        scaler_loaded=flow_detector.scaler is not None,
        ml_algorithm=flow_detector.algorithm,
    )


@superadmin_bp.route('/api/live-alerts', methods=['GET'])
@superadmin_required
def api_live_alerts():
    """Real-time cross-tenant alert feed, global KPIs, and sniffer telemetry for Superadmin."""
    since_id = request.args.get('since_id', default=0, type=int) or 0
    latest_row = db.session.query(db.func.max(Alert.id)).scalar() or 0

    new_alerts_data = []
    if since_id > 0 and latest_row > since_id:
        new_alerts = (
            Alert.query.filter(Alert.id > since_id)
            .order_by(Alert.id.asc())
            .limit(20)
            .all()
        )
        for a in new_alerts:
            wib_dt = (a.created_at + timedelta(hours=7)) if a.created_at else None
            site_obj = a.website
            owner_email = site_obj.owner.email if (site_obj and site_obj.owner) else '-'
            new_alerts_data.append({
                'id': a.id,
                'website_id': a.website_id,
                'website_name': site_obj.name if site_obj else f'Website #{a.website_id}',
                'owner_email': owner_email,
                'attack_type': a.attack_type,
                'severity': a.severity,
                'status': a.status,
                'source_ip': a.source_ip,
                'detail': a.detail,
                'created_at_wib': wib_dt.strftime('%d/%m %H:%M') if wib_dt else '-',
                'created_at_time': wib_dt.strftime('%H:%M:%S WIB') if wib_dt else '-',
                'audit_url': url_for('superadmin.website_alerts', website_id=a.website_id),
            })

    seen_web_id = int(session.get('sa_websites_seen_alert_id', 0) or 0)
    cutoff_5m = datetime.utcnow() - timedelta(minutes=5)
    # Pulihkan status website yang sudah tidak menerima serangan dalam 5 menit terakhir
    for s_stale in Website.query.filter_by(status='Serangan Aktif').all():
        if not Alert.query.filter(Alert.website_id == s_stale.id, Alert.created_at >= cutoff_5m).first():
            s_stale.status = 'Terhubung' if s_stale.last_ping_at else 'Menunggu Konektor'
            db.session.commit()

    unread_attack_sites = (
        db.session.query(db.func.count(db.func.distinct(Alert.website_id)))
        .filter(Alert.id > seen_web_id, Alert.created_at >= cutoff_5m)
        .scalar()
        or 0
    )

    stats = {
        'total_users': User.query.count(),
        'analyst_users': User.query.filter_by(role='analyst').count(),
        'superadmin_users': User.query.filter_by(role='superadmin').count(),
        'suspended_users': User.query.filter_by(is_active_account=False).count(),
        'total_websites': Website.query.count(),
        'connected_websites': Website.query.filter_by(status='Terhubung').count(),
        'attack_websites': Website.query.filter_by(status='Serangan Aktif').count(),
        'unread_attack_websites': unread_attack_sites,
        'suspended_websites': Website.query.filter_by(is_suspended=True).count(),
        'total_alerts': Alert.query.count(),
        'critical_alerts': Alert.query.filter_by(severity='Kritis').count(),
        'ai_calls_today': db.session.query(db.func.coalesce(db.func.sum(User.llm_questions_today), 0)).scalar() or 0,
    }

    return jsonify({
        'success': True,
        'latest_id': latest_row,
        'new_alerts': new_alerts_data,
        'stats': stats,
        'sniffer': {
            'is_running': live_sniffer.is_running,
            'status': live_sniffer.stats.get('status', 'Stopped'),
            'packets_captured': live_sniffer.stats.get('packets_captured', 0),
            'flows_analyzed': live_sniffer.stats.get('flows_analyzed', 0),
        }
    })


@superadmin_bp.route('/users')
@superadmin_required
def users():
    """User, role, quota, and suspension management."""
    q = request.args.get('q', '').strip()
    query = User.query
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            (User.email.ilike(like_q)) |
            (User.username.ilike(like_q)) |
            (User.full_name.ilike(like_q))
        )
    all_users = query.order_by(User.id.asc()).all()
    return render_template('superadmin/users.html', users=all_users, search_q=q)


@superadmin_bp.route('/users/create', methods=['POST'])
@superadmin_required
def create_user():
    """Create a new analyst or superadmin account directly from Superadmin panel."""
    full_name = request.form.get('full_name', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', 'analyst').strip().lower()
    if role not in ('analyst', 'superadmin'):
        role = 'analyst'

    if not full_name or not email or len(password) < 8:
        flash('Nama, email, dan password minimal 8 karakter wajib diisi.', 'danger')
        return redirect(url_for('superadmin.users'))

    if User.query.filter_by(email=email).first():
        flash('Email sudah terdaftar di sistem.', 'warning')
        return redirect(url_for('superadmin.users'))

    base_username = email.split('@')[0] or 'user'
    username = base_username
    counter = 1
    while User.query.filter_by(username=username).first():
        username = f"{base_username}{counter}"
        counter += 1

    try:
        max_websites = max(1, min(100, int(request.form.get('max_websites', 1))))
        llm_limit = max(0, min(10000, int(request.form.get('llm_daily_limit', 50))))
    except ValueError:
        max_websites, llm_limit = 1, 50

    new_user = User(
        username=username,
        full_name=full_name,
        email=email,
        role=role,
        max_websites=max_websites,
        llm_daily_limit=llm_limit,
        is_active_account=True,
    )
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.commit()

    log_admin_action(
        'CREATE_USER',
        target_type='User',
        target_id=new_user.id,
        details=f'Membuat akun {new_user.email} dengan role={role}, max_websites={max_websites}, llm_limit={llm_limit}'
    )
    flash(f'Akun {new_user.email} ({role}) berhasil dibuat.', 'success')
    return redirect(url_for('superadmin.users'))


@superadmin_bp.route('/users/<int:user_id>/update', methods=['POST'])
@superadmin_required
def update_user(user_id):
    """Update user role, website limit, and AI daily quota."""
    target = db.get_or_404(User, user_id)
    new_role = request.form.get('role', target.role).strip().lower()
    if new_role not in ('analyst', 'superadmin'):
        flash('Role tidak valid.', 'danger')
        return redirect(url_for('superadmin.users'))

    if target.id == current_user.id and new_role != 'superadmin':
        flash('Anda tidak dapat menurunkan role akun Anda sendiri.', 'danger')
        return redirect(url_for('superadmin.users'))

    try:
        new_max_sites = max(1, min(100, int(request.form.get('max_websites', target.max_websites or 1))))
        new_llm_limit = max(0, min(10000, int(request.form.get('llm_daily_limit', target.llm_daily_limit or 50))))
    except ValueError:
        flash('Nilai kuota harus berupa angka valid.', 'danger')
        return redirect(url_for('superadmin.users'))

    reset_llm = request.form.get('reset_llm') == '1'
    old_summary = f"role={target.role}, max_sites={target.max_websites}, llm_limit={target.llm_daily_limit}"

    target.role = new_role
    target.max_websites = new_max_sites
    target.llm_daily_limit = new_llm_limit
    if reset_llm:
        target.llm_questions_today = 0

    db.session.commit()
    log_admin_action(
        'UPDATE_USER_GOVERNANCE',
        target_type='User',
        target_id=target.id,
        details=f'{target.email}: [{old_summary}] -> [role={new_role}, max_sites={new_max_sites}, llm_limit={new_llm_limit}, reset_llm={reset_llm}]'
    )
    flash(f'Pengaturan akun {target.email} berhasil diperbarui.', 'success')
    return redirect(url_for('superadmin.users'))


@superadmin_bp.route('/users/<int:user_id>/toggle-status', methods=['POST'])
@superadmin_required
def toggle_user_status(user_id):
    """Suspend or reactivate a user account."""
    target = db.get_or_404(User, user_id)
    if target.id == current_user.id:
        flash('Anda tidak dapat menangguhkan akun Anda sendiri.', 'danger')
        return redirect(url_for('superadmin.users'))

    target.is_active_account = not bool(target.is_active_account)
    db.session.commit()

    state_label = 'diaktifkan kembali' if target.is_active_account else 'ditangguhkan'
    log_admin_action(
        'USER_ACTIVATED' if target.is_active_account else 'USER_SUSPENDED',
        target_type='User',
        target_id=target.id,
        details=f'Akun {target.email} {state_label}'
    )
    flash(f'Akun {target.email} berhasil {state_label}.', 'info')
    return redirect(url_for('superadmin.users'))


@superadmin_bp.route('/users/<int:user_id>/change-password', methods=['POST'])
@superadmin_required
def change_user_password(user_id):
    """Allow Superadmin to reset/change password for any registered user."""
    target = db.get_or_404(User, user_id)
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')
    search_q = request.form.get('q', '').strip()
    redirect_url = url_for('superadmin.users', q=search_q) if search_q else url_for('superadmin.users')

    if len(new_password) < 8:
        flash('Password baru minimal 8 karakter.', 'danger')
        return redirect(redirect_url)

    if len(new_password) > 128:
        flash('Password baru maksimal 128 karakter.', 'danger')
        return redirect(redirect_url)

    if new_password != confirm_password:
        flash('Konfirmasi password tidak cocok dengan password baru.', 'danger')
        return redirect(redirect_url)

    target.set_password(new_password)
    db.session.commit()

    log_admin_action(
        'CHANGE_USER_PASSWORD',
        target_type='User',
        target_id=target.id,
        details=f'Password akun {target.email} diubah oleh Superadmin ({current_user.email})'
    )
    flash(f'Password untuk akun {target.email} berhasil diubah.', 'success')
    return redirect(redirect_url)


@superadmin_bp.route('/websites')
@superadmin_required
def websites():
    """Cross-tenant website inventory, API key governance, and suspension control."""
    # Pulihkan status website yang tidak mengalami serangan dalam 5 menit terakhir
    cutoff_5m = datetime.utcnow() - timedelta(minutes=5)
    for s_stale in Website.query.filter_by(status='Serangan Aktif').all():
        if not Alert.query.filter(Alert.website_id == s_stale.id, Alert.created_at >= cutoff_5m).first():
            s_stale.status = 'Terhubung' if s_stale.last_ping_at else 'Menunggu Konektor'
    db.session.commit()

    # Tandai seluruh alert saat ini sudah dilihat oleh Superadmin di menu Semua Website
    latest_alert_id = db.session.query(db.func.max(Alert.id)).scalar() or 0
    session['sa_websites_seen_alert_id'] = latest_alert_id

    q = request.args.get('q', '').strip()
    query = Website.query
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            (Website.name.ilike(like_q)) |
            (Website.target_url.ilike(like_q))
        )
    all_sites = query.order_by(Website.id.desc()).all()
    return render_template('superadmin/websites.html', sites=all_sites, search_q=q)


@superadmin_bp.route('/websites/<site_id:website_id>/toggle-suspend', methods=['POST'])
@superadmin_required
def toggle_website_suspend(website_id):
    """Suspend or resume telemetry ingestion & WAF gateway for a website."""
    site = db.get_or_404(Website, website_id)
    site.is_suspended = not bool(site.is_suspended)
    db.session.commit()

    action_code = 'WEBSITE_SUSPENDED' if site.is_suspended else 'WEBSITE_RESUMED'
    status_txt = 'ditangguhkan (ingest & gateway diblokir)' if site.is_suspended else 'diaktifkan kembali'
    log_admin_action(
        action_code,
        target_type='Website',
        target_id=site.id,
        details=f'Website "{site.name}" (#{site.id}) {status_txt}'
    )
    flash(f'Website "{site.name}" berhasil {status_txt}.', 'warning' if site.is_suspended else 'success')
    return redirect(url_for('superadmin.websites'))


@superadmin_bp.route('/websites/<site_id:website_id>/rotate-key', methods=['POST'])
@superadmin_required
def rotate_website_key(website_id):
    """Force-rotate a website's sensor API key when compromised or abused."""
    site = db.get_or_404(Website, website_id)
    old_suffix = (site.api_key or '')[-6:]
    site.api_key = Website.generate_api_key()
    db.session.commit()

    log_admin_action(
        'ROTATE_WEBSITE_API_KEY',
        target_type='Website',
        target_id=site.id,
        details=f'Rotasi paksa API key untuk "{site.name}" (#{site.id}), akhiran lama ...{old_suffix}'
    )
    flash(f'API key untuk "{site.name}" telah dirotasi. Pemilik harus memperbarui konektor nids_agent.php.', 'info')
    return redirect(url_for('superadmin.websites'))


@superadmin_bp.route('/websites/<site_id:website_id>/alerts')
@superadmin_required
def website_alerts(website_id):
    """Read-only cross-tenant forensic alert inspection for Superadmin."""
    latest_alert_id = db.session.query(db.func.max(Alert.id)).scalar() or 0
    session['sa_websites_seen_alert_id'] = latest_alert_id
    site = db.get_or_404(Website, website_id)
    alerts = Alert.query.filter_by(website_id=site.id).order_by(Alert.created_at.desc()).limit(100).all()
    log_admin_action(
        'INSPECT_WEBSITE_ALERTS',
        target_type='Website',
        target_id=site.id,
        details=f'Inspeksi read-only alert website "{site.name}" (#{site.id})'
    )
    return render_template('superadmin/website_alerts.html', target_site=site, alerts=alerts)


@superadmin_bp.route('/system')
@superadmin_required
def system():
    """Engine health, AI server key status, and platform audit logs."""
    from detectors.cicids_flow_detector import flow_detector
    from detectors.web_attack_detector import web_attack_detector

    server_llm_configured = bool(SecurityAssistantService.get_effective_api_key())
    audit_logs = AdminAuditLog.query.order_by(AdminAuditLog.created_at.desc()).limit(60).all()
    web_info = web_attack_detector.get_model_info()

    sys_info = {
        'db_dialect': db.engine.dialect.name,
        'max_upload_mb': round((Config.MAX_CONTENT_LENGTH or 0) / (1024 * 1024)),
        'default_ddos_req': Config.DEFAULT_DDOS_THRESHOLD_REQ,
        'default_ddos_win': Config.DEFAULT_DDOS_WINDOW_SEC,
        'default_llm_limit': Config.LLM_DAILY_LIMIT_PER_USER,
        'server_llm_configured': server_llm_configured,
        'xgb_loaded': flow_detector.xgb_model is not None,
        'scaler_loaded': flow_detector.scaler is not None,
        'algorithm': flow_detector.algorithm,
        'web_model_loaded': bool(web_info.get('loaded')),
        'web_model_algorithm': web_info.get('algorithm', 'XGBoost + TF-IDF'),
        'web_model_classes': len(web_info.get('classes', [])),
    }

    return render_template(
        'superadmin/system.html',
        sys_info=sys_info,
        sniffer_running=live_sniffer.is_running,
        sniffer_stats=live_sniffer.stats,
        audit_logs=audit_logs,
    )


@superadmin_bp.route('/telegram', methods=['GET', 'POST'])
@superadmin_required
def telegram_settings():
    """Pengaturan bot Telegram khusus Superadmin (1-Bot platform mode, cakupan serangan ke platform NIDS)."""
    if request.method == 'POST':
        level = request.form.get('telegram_alert_level', 'Kritis').strip()
        current_user.telegram_alert_level = level if level in ('Kritis', 'Semua') else 'Kritis'
        db.session.commit()

        log_admin_action(
            'UPDATE_SUPERADMIN_TELEGRAM',
            target_type='User',
            target_id=current_user.id,
            details=f'Filter Telegram Superadmin diubah menjadi: {current_user.telegram_alert_level}'
        )
        flash('Filter severity notifikasi berhasil disimpan.', 'success')
        return redirect(url_for('superadmin.telegram_settings'))

    bot_username = current_app.config.get('TELEGRAM_BOT_USERNAME', 'cyber_guard_id_bot')
    return render_template(
        'settings/telegram.html',
        is_superadmin_mode=True,
        form_action=url_for('superadmin.telegram_settings'),
        test_url=url_for('superadmin.telegram_test'),
        connect_url=url_for('superadmin.telegram_connect'),
        disconnect_url=url_for('superadmin.telegram_disconnect'),
        status_url=url_for('superadmin.telegram_status'),
        bot_username=bot_username,
    )


@superadmin_bp.route('/telegram/connect')
@superadmin_required
def telegram_connect():
    """Generate deep-link token dan redirect Superadmin ke t.me/bot?start=link_<token>."""
    from services.telegram_listener import generate_link_token
    token = generate_link_token()
    current_user.telegram_link_token = token
    current_user.telegram_enabled = False
    current_user.telegram_chat_id = ''
    current_user.telegram_bot_token = ''
    db.session.commit()

    bot_username = current_app.config.get('TELEGRAM_BOT_USERNAME', 'cyber_guard_id_bot')
    return redirect(f"https://t.me/{bot_username}?start=link_{token}")


@superadmin_bp.route('/telegram/disconnect', methods=['POST'])
@superadmin_required
def telegram_disconnect():
    """Putuskan koneksi Telegram Superadmin."""
    current_user.telegram_chat_id = ''
    current_user.telegram_bot_token = ''
    current_user.telegram_enabled = False
    current_user.telegram_link_token = None
    db.session.commit()
    log_admin_action(
        'DISCONNECT_SUPERADMIN_TELEGRAM',
        target_type='User',
        target_id=current_user.id,
        details='Koneksi Telegram Superadmin diputus'
    )
    flash('Koneksi Telegram berhasil diputus.', 'info')
    return redirect(url_for('superadmin.telegram_settings'))


@superadmin_bp.route('/telegram/status')
@superadmin_required
def telegram_status():
    """AJAX: cek apakah Telegram Superadmin sudah terhubung."""
    db.session.refresh(current_user)
    connected = bool(current_user.telegram_enabled and current_user.telegram_chat_id)
    return jsonify({'connected': connected})


@superadmin_bp.route('/telegram/test', methods=['POST'])
@superadmin_required
def telegram_test():
    """Uji pengiriman pesan Telegram untuk akun Superadmin."""
    data = request.get_json(silent=True) or {}
    token = (data.get('bot_token') or current_user.telegram_bot_token or current_app.config.get('TELEGRAM_BOT_TOKEN') or '').strip()
    chat_id = (data.get('chat_id') or current_user.telegram_chat_id or '').strip()
    ok, msg = TelegramService.test_connection(token, chat_id, scope_label='Serangan Platform NIDS Saja')
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


# ── Routes: Manajemen Dataset & Pelatihan AI (Khusus Superadmin) ─────────────
@superadmin_bp.route('/datasets', methods=['GET'])
@superadmin_required
def datasets():
    """Halaman khusus Superadmin untuk menambah dataset bebas & melatih ulang AI NIDS."""
    from detectors.cicids_flow_detector import CICIDS_14_FEATURES, flow_detector
    from detectors.ciciot2023_detector import ciciot2023_detector
    from detectors.custom_tabular_detector import custom_tabular_detector
    from detectors.web_attack_detector import web_attack_detector
    from services.dataset_trainer import get_retrain_state

    ds_rows = TrainingDataset.query.order_by(TrainingDataset.created_at.desc()).all()
    datasets_view = []
    for ds in ds_rows:
        try:
            dist = json.loads(ds.class_distribution or '{}')
        except Exception:
            dist = {}
        try:
            prev = json.loads(ds.preview_rows or '[]')
        except Exception:
            prev = []
        datasets_view.append({
            'obj': ds,
            'dist': dist,
            'preview': prev,
        })

    retrain_logs_raw = RetrainLog.query.order_by(RetrainLog.started_at.desc()).limit(30).all()
    retrain_logs = []
    for rl in retrain_logs_raw:
        try:
            cls_list = json.loads(rl.classes_trained or '[]')
        except Exception:
            cls_list = []
        try:
            ds_used = json.loads(rl.datasets_used or '[]')
        except Exception:
            ds_used = []
        retrain_logs.append({
            'obj': rl,
            'classes': cls_list,
            'datasets': ds_used,
        })

    web_info = web_attack_detector.get_model_info()
    flow_info = flow_detector.get_model_info()
    ciciot_info = ciciot2023_detector.get_model_info()
    tabular_info = custom_tabular_detector.get_model_info()
    base_web_exists = os.path.exists(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'web_attack_combined.csv'))
    base_flow_exists = os.path.exists(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'cicids_base.csv'))

    return render_template(
        'superadmin/datasets.html',
        datasets_view=datasets_view,
        retrain_logs=retrain_logs,
        web_info=web_info,
        flow_info=flow_info,
        ciciot_info=ciciot_info,
        tabular_info=tabular_info,
        retrain_state=get_retrain_state(),
        cicids_features=CICIDS_14_FEATURES,
        base_web_exists=base_web_exists,
        base_flow_exists=base_flow_exists,
    )


@superadmin_bp.route('/datasets/inspect-csv', methods=['POST'])
@superadmin_required
def datasets_inspect_csv():
    """AJAX: analisis header CSV agar Superadmin bisa memetakan kolom secara bebas."""
    from services.dataset_trainer import inspect_csv_upload
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify({'success': False, 'message': 'File CSV belum dipilih.'}), 400
    try:
        info = inspect_csv_upload(f)
        return jsonify({'success': True, **info})
    except Exception as exc:
        return jsonify({'success': False, 'message': str(exc)}), 400


@superadmin_bp.route('/datasets/upload', methods=['POST'])
@superadmin_required
def datasets_upload():
    """Unggah & validasi dataset baru (khusus Superadmin)."""
    from services.dataset_trainer import validate_and_store_dataset

    f = request.files.get('file')
    if not f or not f.filename:
        flash('Pilih file CSV terlebih dahulu.', 'danger')
        return redirect(url_for('superadmin.datasets'))

    name = request.form.get('name', '').strip()
    description = request.form.get('description', '').strip()
    model_type = request.form.get('model_type', 'auto').strip()
    payload_col = request.form.get('payload_col', 'auto').strip()
    label_col = request.form.get('label_col', 'auto').strip()

    try:
        meta = validate_and_store_dataset(
            file_storage=f,
            name=name,
            description=description,
            model_type=model_type,
            payload_col=payload_col,
            label_col=label_col,
            uploader_id=current_user.id,
        )
        ds = TrainingDataset(**meta)
        db.session.add(ds)
        db.session.commit()

        log_admin_action(
            'UPLOAD_TRAINING_DATASET',
            target_type='TrainingDataset',
            target_id=ds.id,
            details=f'Unggah dataset "{ds.name}" ({ds.model_type}, {ds.row_count} baris, kelas: {ds.class_distribution})'
        )
        flash(f'Dataset "{ds.name}" ({ds.row_count:,} baris valid) berhasil disimpan dan siap dilatih.', 'success')
    except Exception as exc:
        flash(f'Gagal memvalidasi dataset: {exc}', 'danger')

    return redirect(url_for('superadmin.datasets'))


@superadmin_bp.route('/datasets/sample-csv', methods=['GET'])
@superadmin_required
def datasets_sample_csv():
    """Unduh CSV contoh berisi kelas serangan baru (Command Injection, Path Traversal, SSTI)."""
    from services.dataset_trainer import generate_sample_web_csv
    csv_text = generate_sample_web_csv()
    resp = Response(csv_text, mimetype='text/csv')
    resp.headers['Content-Disposition'] = 'attachment; filename=sample_custom_attacks_nids.csv'
    return resp


@superadmin_bp.route('/datasets/<int:ds_id>/toggle', methods=['POST'])
@superadmin_required
def datasets_toggle(ds_id):
    """Aktifkan/nonaktifkan keikutsertaan dataset dalam pelatihan ulang."""
    ds = db.get_or_404(TrainingDataset, ds_id)
    ds.is_active = not bool(ds.is_active)
    db.session.commit()
    log_admin_action(
        'TOGGLE_TRAINING_DATASET',
        target_type='TrainingDataset',
        target_id=ds.id,
        details=f'Dataset "{ds.name}" diubah menjadi {"Aktif" if ds.is_active else "Nonaktif"}'
    )
    flash(f'Dataset "{ds.name}" kini {"diikutkan" if ds.is_active else "dinonaktifkan"} untuk pelatihan.', 'info')
    return redirect(url_for('superadmin.datasets'))


@superadmin_bp.route('/datasets/<int:ds_id>/delete', methods=['POST'])
@superadmin_required
def datasets_delete(ds_id):
    """Hapus dataset tambahan Superadmin beserta file fisiknya."""
    ds = db.get_or_404(TrainingDataset, ds_id)
    ds_name = ds.name
    fpath = ds.file_path
    db.session.delete(ds)
    db.session.commit()
    if fpath and os.path.exists(fpath):
        try:
            os.remove(fpath)
        except OSError:
            pass
    log_admin_action(
        'DELETE_TRAINING_DATASET',
        target_type='TrainingDataset',
        target_id=ds_id,
        details=f'Menghapus dataset pelatihan "{ds_name}"'
    )
    flash(f'Dataset "{ds_name}" berhasil dihapus.', 'success')
    return redirect(url_for('superadmin.datasets'))


@superadmin_bp.route('/datasets/retrain', methods=['POST'])
@superadmin_required
def datasets_retrain():
    """Mulai pelatihan ulang AI (asinkron di background thread) dengan dataset aktif."""
    from services.dataset_trainer import start_retrain_async

    data = request.get_json(silent=True) or request.form
    model_type = (data.get('model_type') or 'web_attack').strip()
    include_base = str(data.get('include_base', 'true')).lower() not in ('0', 'false', 'no')
    force_save = str(data.get('force_save', 'false')).lower() in ('1', 'true', 'yes')

    ok, msg, log_id = start_retrain_async(
        flask_app=current_app._get_current_object(),
        model_type=model_type,
        triggered_by_id=current_user.id,
        include_base=include_base,
        force_save=force_save,
    )
    if request.is_json:
        return jsonify({'success': ok, 'message': msg, 'log_id': log_id}), (200 if ok else 409)
    flash(msg, 'success' if ok else 'warning')
    return redirect(url_for('superadmin.datasets'))


@superadmin_bp.route('/datasets/retrain-status', methods=['GET'])
@superadmin_required
def datasets_retrain_status():
    """AJAX polling status pelatihan ulang & info model aktif."""
    from detectors.cicids_flow_detector import flow_detector
    from detectors.custom_tabular_detector import custom_tabular_detector
    from detectors.web_attack_detector import web_attack_detector
    from services.dataset_trainer import get_retrain_state

    state = get_retrain_state()
    latest_log = None
    if state.get('log_id'):
        row = db.session.get(RetrainLog, state['log_id'])
        if row:
            latest_log = {
                'id': row.id,
                'status': row.status,
                'acc_before': row.acc_before,
                'acc_after': row.acc_after,
                'f1_before': row.f1_before,
                'f1_after': row.f1_after,
                'duration_sec': row.duration_sec,
                'message': row.message,
            }
    return jsonify({
        'state': state,
        'latest_log': latest_log,
        'web_info': web_attack_detector.get_model_info(),
        'flow_info': flow_detector.get_model_info(),
        'tabular_info': custom_tabular_detector.get_model_info(),
    })


@superadmin_bp.route('/datasets/rollback', methods=['POST'])
@superadmin_required
def datasets_rollback():
    """Kembalikan model AI ke versi backup (.bak) sebelum retrain terakhir."""
    from services.dataset_trainer import rollback_model
    model_type = (request.form.get('model_type') or 'web_attack').strip()
    ok, msg = rollback_model(model_type, current_user.id)
    if ok:
        log_admin_action(
            'ROLLBACK_ML_MODEL',
            target_type='MLModel',
            target_id=model_type,
            details=msg,
        )
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('superadmin.datasets'))


