"""
NIDS Monitor - Network Intrusion Detection System
Entry Point: app.py
Kelompok 10 - AI for Security
"""

import os
import sys

# Ensure this project folder is always on Python import path
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import time
import math
import hashlib
import threading
import secrets
import re
import ipaddress
import socket
import requests
from datetime import datetime, timedelta

from flask import Flask, render_template, redirect, url_for, request, flash, jsonify, session, Response, stream_with_context, send_file, abort
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash

from config import Config
from models import db, User, Website, Alert, LogEntry, TrafficMetric, ChatMessage, AdminAuditLog
from detectors.ddos_detector import ddos_detector
from detectors.web_attack_detector import web_attack_detector
from services.telegram_service import TelegramService
from services.assistant_service import answer_security_question
from services.mitigation_guide import get_mitigation
from services.live_sniffer import live_sniffer
from services.self_defense import inspect_platform_request, record_failed_login
from services.i18n import translate_html_to_en, translate_text, JS_EN_MAP
from services.email_service import send_otp_email
import services.telegram_listener as telegram_listener
from utils.auth import superadmin_required, log_admin_action
from utils.id_cipher import SiteIdConverter, encode_site_id
from routes.superadmin import superadmin_bp

# ── Init App ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config.from_object(Config)
app.url_map.converters['site_id'] = SiteIdConverter
# Percayai header reverse proxy (Nginx + Cloudflare Tunnel) agar https:// & IP asli akurat
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

db.init_app(app)
app.register_blueprint(superadmin_bp)

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Silakan login terlebih dahulu.'

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@app.errorhandler(403)
def forbidden_error(e):
    if '/api/' in request.path or request.is_json:
        return jsonify({'error': 'Akses ditolak (403 Forbidden).'}), 403
    flash('Akses ditolak: Anda tidak memiliki izin untuk membuka halaman tersebut.', 'danger')
    if current_user.is_authenticated and getattr(current_user, 'is_superadmin', False):
        return redirect(url_for('superadmin.overview'))
    return redirect(url_for('websites' if current_user.is_authenticated else 'login'))

# Inisialisasi Live Sniffer Service
live_sniffer.app = app
live_sniffer.start(mode='Hybrid Live Sniffing')


@app.after_request
def _translate_en_response(response):
    """Terjemahkan otomatis seluruh halaman HTML Verix ke Bahasa Inggris saat mode EN aktif."""
    try:
        if session.get('lang') != 'en':
            return response
        if request.path.startswith(('/gateway/', '/static/')):
            return response
        if response.direct_passthrough:
            return response
        ctype = (response.content_type or '').lower()
        if 'text/html' not in ctype:
            return response
        raw_html = response.get_data(as_text=True)
        if not raw_html:
            return response
        translated = translate_html_to_en(raw_html)
        if translated != raw_html:
            response.set_data(translated)
    except Exception:
        pass
    return response


@app.before_request
def _platform_self_defense():
    return inspect_platform_request(app)


def sync_active_attack_websites(cooldown_minutes=5):
    """Pulihkan otomatis status 'Serangan Aktif' ke 'Terhubung' jika tidak ada alert dalam 5 menit terakhir."""
    stale_sites = Website.query.filter_by(status='Serangan Aktif').all()
    if not stale_sites:
        return
    cutoff = datetime.utcnow() - timedelta(minutes=cooldown_minutes)
    changed = False
    for s in stale_sites:
        has_recent = Alert.query.filter(Alert.website_id == s.id, Alert.created_at >= cutoff).first() is not None
        if not has_recent:
            s.status = 'Terhubung' if s.last_ping_at else 'Menunggu Konektor'
            changed = True
    if changed:
        db.session.commit()


@app.context_processor
def _inject_i18n_and_brand():
    lang = session.get('lang', 'id')
    if lang not in ('id', 'en'):
        lang = 'id'

    def tr(id_text, en_text):
        return en_text if lang == 'en' else id_text

    recaptcha_site_key = (app.config.get('RECAPTCHA_SITE_KEY') or '').strip()
    recaptcha_secret_key = (app.config.get('RECAPTCHA_SECRET_KEY') or '').strip()
    google_client_id = (app.config.get('GOOGLE_CLIENT_ID') or '').strip()
    google_client_secret = (app.config.get('GOOGLE_CLIENT_SECRET') or '').strip()

    return {
        'lang': lang,
        'tr': tr,
        'brand_name': 'Verix',
        'recaptcha_site_key': recaptcha_site_key,
        'recaptcha_enabled': bool(recaptcha_site_key and recaptcha_secret_key),
        'google_oauth_enabled': bool(google_client_id and google_client_secret),
        'js_en_map': JS_EN_MAP,
    }


@app.route('/set-lang/<lang_code>')
def set_lang(lang_code):
    if lang_code in ('id', 'en'):
        session['lang'] = lang_code
    next_url = request.args.get('next') or ''
    if next_url.startswith('/') and not next_url.startswith('//'):
        return redirect(next_url)
    ref = request.referrer or ''
    if ref:
        parsed_ref = urllib.parse.urlparse(ref)
        parsed_req = urllib.parse.urlparse(request.host_url)
        if parsed_ref.netloc == parsed_req.netloc and parsed_ref.path:
            target = parsed_ref.path + (f'?{parsed_ref.query}' if parsed_ref.query else '')
            return redirect(target)
    return redirect(url_for('index'))


@app.context_processor
def _inject_superadmin_badges():
    if current_user.is_authenticated and getattr(current_user, 'is_superadmin', False):
        try:
            sync_active_attack_websites(cooldown_minutes=5)
            seen_id = int(session.get('sa_websites_seen_alert_id', 0) or 0)
            cutoff = datetime.utcnow() - timedelta(minutes=5)
            unread_attack_sites = (
                db.session.query(db.func.count(db.func.distinct(Alert.website_id)))
                .filter(Alert.id > seen_id, Alert.created_at >= cutoff)
                .scalar()
                or 0
            )
        except Exception:
            db.session.rollback()
            unread_attack_sites = 0
        return {'sa_attack_websites_count': unread_attack_sites}
    return {'sa_attack_websites_count': 0}

import urllib.parse

@app.template_filter('wib')
def filter_to_wib(dt, fmt='%d/%m %H:%M:%S'):
    """Konversi waktu UTC ke Waktu Indonesia Barat (WIB, UTC+7)."""
    if not dt:
        return '–'
    dt_wib = dt + timedelta(hours=7)
    return dt_wib.strftime(fmt)

@app.template_filter('unquote')
def filter_unquote(val):
    """Decode string URL encoded ke teks terbaca."""
    if not val:
        return ''
    return urllib.parse.unquote(str(val))


# ── Routes: Auth & Landing ───────────────────────────────────────────────────
@app.route('/')
def index():
    if current_user.is_authenticated:
        if getattr(current_user, 'is_superadmin', False):
            return redirect(url_for('superadmin.overview'))
        # Auto-resume: redirect ke website terakhir yang dipantau
        last_id = session.get('last_website_id')
        if last_id:
            # Pastikan website masih milik user ini
            site = Website.query.filter_by(id=last_id, user_id=current_user.id).first()
            if site:
                return redirect(url_for('dashboard', website_id=last_id))
        # Cek apakah user punya website, langsung ke dashboard website pertama
        first_site = Website.query.filter_by(user_id=current_user.id).first()
        if first_site:
            return redirect(url_for('dashboard', website_id=first_site.id))
        # Belum punya website
        return redirect(url_for('websites'))
    # Jika belum login, tampilkan landing page publik
    return render_template('landing.html')


@app.route('/landing')
def landing():
    """Halaman publik Landing Page Verix."""
    return render_template('landing.html')


@app.route('/about')
def about_page():
    """Halaman publik Tentang Platform Verix."""
    return render_template('about.html')


@app.route('/contact', methods=['GET', 'POST'])
def contact_page():
    """Halaman publik Kontak & Formulir Pertanyaan Verix."""
    if request.method == 'POST':
        lang = session.get('lang', 'id')
        ok_captcha, captcha_err = verify_recaptcha(
            request.form.get('g-recaptcha-response', ''),
            request.remote_addr,
        )
        if not ok_captcha:
            flash(captcha_err, 'warning')
            return redirect(url_for('contact_page'))

        name = request.form.get('name', '').strip()[:120]
        email = request.form.get('email', '').strip()[:150]
        topic = request.form.get('topic', 'Umum').strip()[:80]
        message = request.form.get('message', '').strip()[:2000]

        if not name or not email or not message:
            flash(
                'Please complete your name, email, and message.'
                if lang == 'en'
                else 'Nama, alamat email, dan pesan wajib diisi.',
                'warning',
            )
            return redirect(url_for('contact_page'))
        if '@' not in email or '.' not in email.split('@')[-1]:
            flash(
                'Please enter a valid email address.'
                if lang == 'en'
                else 'Format alamat email tidak valid.',
                'warning',
            )
            return redirect(url_for('contact_page'))

        # Simpan pesan kontak secara aman ke file lokal data/contact_messages.json
        try:
            import json as _json
            contact_file = os.path.join(BASE_DIR, 'data', 'contact_messages.json')
            entries = []
            if os.path.exists(contact_file):
                with open(contact_file, 'r', encoding='utf-8') as f:
                    entries = _json.load(f)
                    if not isinstance(entries, list):
                        entries = []
            entries.append({
                'timestamp_utc': datetime.utcnow().isoformat() + 'Z',
                'name': name,
                'email': email,
                'topic': topic,
                'message': message,
                'source_ip': request.remote_addr or '',
            })
            with open(contact_file, 'w', encoding='utf-8') as f:
                _json.dump(entries[-200:], f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        flash(
            'Thank you! Your message has been received by the Verix team.'
            if lang == 'en'
            else 'Terima kasih! Pesan Anda telah diterima oleh tim Verix.',
            'success',
        )
        return redirect(url_for('contact_page'))

    return render_template('contact.html')


def validate_strong_password(password: str, lang: str = 'id'):
    """Validasi password kuat: min. 8 karakter + huruf besar + huruf kecil + angka + simbol."""
    missing = []
    if len(password or '') < 8:
        missing.append('at least 8 characters' if lang == 'en' else 'minimal 8 karakter')
    if not re.search(r'[A-Z]', password or ''):
        missing.append('an uppercase letter (A-Z)' if lang == 'en' else 'huruf besar (A-Z)')
    if not re.search(r'[a-z]', password or ''):
        missing.append('a lowercase letter (a-z)' if lang == 'en' else 'huruf kecil (a-z)')
    if not re.search(r'\d', password or ''):
        missing.append('a number (0-9)' if lang == 'en' else 'angka (0-9)')
    if not re.search(r'[^A-Za-z0-9\s]', password or ''):
        missing.append('a symbol (!@#$%...)' if lang == 'en' else 'simbol (!@#$%...)')
    if missing:
        prefix = 'Password must contain: ' if lang == 'en' else 'Password wajib mengandung: '
        return False, prefix + ', '.join(missing) + '.'
    return True, ''


class _IPv4HTTPAdapter(requests.adapters.HTTPAdapter):
    """Paksa soket IPv4 agar koneksi ke Google API (reCAPTCHA & OAuth) tidak hang di VPS NAT."""
    def init_poolmanager(self, *args, **kwargs):
        kwargs['source_address'] = ('0.0.0.0', 0)
        return super().init_poolmanager(*args, **kwargs)


google_api_session = requests.Session()
google_api_session.mount('https://', _IPv4HTTPAdapter(pool_connections=10, pool_maxsize=10, max_retries=1))


def verify_recaptcha(token: str, remote_ip: str = ''):
    """Verifikasi token Google reCAPTCHA v2 jika RECAPTCHA_SITE_KEY & SECRET_KEY sudah diisi di .env."""
    site_key = (app.config.get('RECAPTCHA_SITE_KEY') or '').strip()
    secret_key = (app.config.get('RECAPTCHA_SECRET_KEY') or '').strip()
    if not site_key or not secret_key:
        # Mode pengembangan sebelum kunci reCAPTCHA diisi di .env
        return True, ''
    lang = session.get('lang', 'id')
    token = (token or '').strip()
    if not token:
        msg = (
            'Please complete the reCAPTCHA verification first.'
            if lang == 'en'
            else 'Silakan centang verifikasi reCAPTCHA terlebih dahulu.'
        )
        return False, msg

    # Catatan: parameter remoteip sengaja tidak dikirim karena bersifat opsional pada Google reCAPTCHA API
    # dan sering menyebabkan false-reject di belakang Cloudflare/proxy (mismatch IPv4 vs IPv6).
    form_data = {
        'secret': secret_key,
        'response': token,
    }
    payload = {}
    last_exc = None
    attempts = [
        (google_api_session, 'https://www.google.com/recaptcha/api/siteverify'),
        (requests, 'https://www.recaptcha.net/recaptcha/api/siteverify'),
    ]
    for client_obj, verify_url in attempts:
        try:
            resp = client_obj.post(verify_url, data=form_data, timeout=8)
            if resp.ok:
                payload = resp.json()
                last_exc = None
                break
        except Exception as exc:
            last_exc = exc
            app.logger.warning(f"[reCAPTCHA] Request ke {verify_url} gagal: {exc}")

    if payload.get('success'):
        return True, ''

    error_codes = payload.get('error-codes') or []
    app.logger.warning(
        f"[reCAPTCHA] Verifikasi ditolak: errors={error_codes} hostname={payload.get('hostname')} "
        f"token_len={len(token)} site_tail={site_key[-6:]} sec_tail={secret_key[-6:]} exc={last_exc}"
    )

    if last_exc is not None and not error_codes:
        msg = (
            'Verification service is temporarily unavailable. Please try again in a moment.'
            if lang == 'en'
            else 'Layanan verifikasi sedang sibuk. Silakan coba beberapa saat lagi.'
        )
        return False, msg

    if 'timeout-or-duplicate' in error_codes:
        msg = (
            'reCAPTCHA verification expired. Please check the box again.'
            if lang == 'en'
            else 'Verifikasi reCAPTCHA sudah kedaluwarsa. Silakan centang ulang.'
        )
        return False, msg

    msg = (
        'reCAPTCHA verification failed. Please try again.'
        if lang == 'en'
        else 'Verifikasi reCAPTCHA gagal. Silakan coba lagi.'
    )
    return False, msg


def _complete_user_login(user, via_google=False):
    """Helper terpusat untuk menyelesaikan login user standar (email/password & Google OAuth)."""
    if getattr(user, 'is_superadmin', False):
        log_admin_action(
            'SUPERADMIN_LOGIN_BLOCKED_AT_USER_PORTAL',
            target_type='User',
            target_id=user.id,
            details=f"Percobaan login Superadmin lewat portal user biasa ({'Google OAuth' if via_google else 'Password'}): {user.email}",
            actor=user,
        )
        flash('Portal ini khusus pengguna standar. Superadmin wajib masuk melalui portal Superadmin terpisah.', 'warning')
        return redirect(url_for('login'))

    if not user.is_active_account:
        flash('Akun Anda sedang ditangguhkan oleh Superadmin. Hubungi administrator platform.', 'danger')
        return redirect(url_for('login'))

    login_user(user, remember=True)
    last_target = user.last_selected_target_id
    if last_target:
        site = Website.query.filter_by(id=last_target, user_id=user.id).first()
        if site:
            session['last_website_id'] = last_target
            flash(f'Selamat datang kembali, {user.full_name or user.email}!', 'success')
            return redirect(url_for('dashboard', website_id=last_target))

    first_site = Website.query.filter_by(user_id=user.id).first()
    if first_site:
        session['last_website_id'] = first_site.id
        flash(f'Selamat datang, {user.full_name or user.email}!', 'success')
        return redirect(url_for('dashboard', website_id=first_site.id))

    flash(f'Selamat datang, {user.full_name or user.email}! Tambahkan website pertama Anda.', 'success')
    return redirect(url_for('websites'))


DISPOSABLE_EMAIL_DOMAINS = {
    'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'guerrillamail.org',
    'tempmail.com', 'temp-mail.org', 'temp-mail.io', '10minutemail.com', '10minutemail.net',
    'yopmail.com', 'yopmail.fr', 'sharklasers.com', 'throwawaymail.com', 'maildrop.cc',
    'fakeinbox.com', 'trashmail.com', 'getnada.com', 'nada.email', 'dispostable.com',
    'moakt.com', 'emailondeck.com', 'mohmal.com', 'tempmailo.com', 'minutemail.com',
    'mailnesia.com', 'mytemp.email', 'burnermail.io', 'dropmail.me', 'inboxkitten.com',
    'example.com', 'example.org', 'example.net', 'test.com', 'localhost', 'invalid',
}
_google_mx_cache = {}


def is_google_managed_domain(domain: str) -> bool:
    """Cek apakah domain adalah Gmail atau Google Workspace (MX mengarah ke server mail Google)."""
    dom = (domain or '').strip().lower().rstrip('.')
    if not dom or dom in DISPOSABLE_EMAIL_DOMAINS:
        return False
    if dom in ('gmail.com', 'googlemail.com'):
        return True
    now = time.time()
    cached = _google_mx_cache.get(dom)
    if cached and (now - cached[1]) < 3600:
        return cached[0]
    is_google = False
    try:
        resp = google_api_session.get(
            f'https://dns.google/resolve?name={urllib.parse.quote(dom)}&type=MX',
            timeout=4,
        )
        if resp.ok:
            data = resp.json() or {}
            for ans in (data.get('Answer') or []):
                mx_val = str(ans.get('data') or '').lower()
                if any(g in mx_val for g in ('google.com', 'googlemail.com', 'smtp.google.com')):
                    is_google = True
                    break
    except Exception:
        is_google = False
    _google_mx_cache[dom] = (is_google, now)
    return is_google


def validate_google_email(email: str, lang: str = 'id'):
    """Validasi ketat agar hanya email/Gmail resmi yang terdaftar di ekosistem Google yang diterima."""
    em = (email or '').strip().lower()
    if not re.match(r'^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,24}$', em):
        return False, (
            'Invalid email address format.'
            if lang == 'en'
            else 'Format alamat email tidak valid.'
        )
    local_part, _, domain = em.partition('@')
    if '..' in local_part or local_part.startswith('.') or local_part.endswith('.'):
        return False, (
            'Invalid email address format.'
            if lang == 'en'
            else 'Format alamat email tidak valid.'
        )
    if domain in DISPOSABLE_EMAIL_DOMAINS:
        return False, (
            'Disposable or fake email domains are not allowed. Please use a real Google/Gmail account.'
            if lang == 'en'
            else 'Email sementara / bodong tidak diperbolehkan. Gunakan akun Google / Gmail asli Anda.'
        )
    if not is_google_managed_domain(domain):
        return False, (
            'Only verified Google / Gmail accounts are allowed to access Verix.'
            if lang == 'en'
            else 'Hanya email Gmail atau domain yang terdaftar di Google yang diperbolehkan di Verix.'
        )
    return True, ''


# ── Login Rate-Limit (Maks 5x Salah Password -> Lockout 60 Detik) ────────────
LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 60
_login_attempt_lock = threading.Lock()
_login_attempt_state = {}  # key -> {'attempts': int, 'locked_until': float}


def _get_client_ip_clean() -> str:
    fwd = (request.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
    return (fwd or request.remote_addr or '127.0.0.1')[:64]


def _get_login_lockout_remaining(client_ip: str, email: str = '') -> int:
    """Ambil sisa detik lockout login (0 jika tidak terkunci). Otomatis reset jika masa 1 menit habis."""
    now = time.time()
    max_rem = 0
    with _login_attempt_lock:
        keys_to_check = [f'ip:{client_ip}']
        if email:
            keys_to_check.append(f'em:{client_ip}:{email.lower()}')
        for k in keys_to_check:
            st = _login_attempt_state.get(k)
            if not st:
                continue
            lu = st.get('locked_until', 0.0)
            if lu > now:
                max_rem = max(max_rem, int(math.ceil(lu - now)))
            elif lu > 0.0 and now >= lu:
                # Masa lockout sudah habis -> reset hitungan gagal
                _login_attempt_state.pop(k, None)
    sess_lu = float(session.get('login_lockout_until') or 0.0)
    if sess_lu > now:
        max_rem = max(max_rem, int(math.ceil(sess_lu - now)))
    elif sess_lu > 0.0:
        session.pop('login_lockout_until', None)
    return max_rem


def _record_login_password_failure(client_ip: str, email: str):
    """Catat salah password (maks 5x). Mengembalikan (remaining_attempts, locked_seconds)."""
    now = time.time()
    key = f'em:{client_ip}:{email.lower()}' if email else f'ip:{client_ip}'
    ip_key = f'ip:{client_ip}'
    with _login_attempt_lock:
        st = _login_attempt_state.get(key)
        if not st or (st.get('locked_until', 0.0) > 0.0 and now >= st.get('locked_until', 0.0)):
            st = {'attempts': 0, 'locked_until': 0.0}
        st['attempts'] += 1
        if st['attempts'] >= LOGIN_MAX_ATTEMPTS:
            locked_until = now + LOGIN_LOCKOUT_SECONDS
            st['locked_until'] = locked_until
            _login_attempt_state[key] = st
            _login_attempt_state[ip_key] = {'attempts': LOGIN_MAX_ATTEMPTS, 'locked_until': locked_until}
            session['login_lockout_until'] = locked_until
            return 0, LOGIN_LOCKOUT_SECONDS
        _login_attempt_state[key] = st
        remaining = max(0, LOGIN_MAX_ATTEMPTS - st['attempts'])
        return remaining, 0


def _clear_login_failures(client_ip: str, email: str = ''):
    with _login_attempt_lock:
        _login_attempt_state.pop(f'ip:{client_ip}', None)
        if email:
            _login_attempt_state.pop(f'em:{client_ip}:{email.lower()}', None)
    session.pop('login_lockout_until', None)


# ── Pending Email OTP Registration Store (Berlaku 10 Menit, Resend Cooldown 60 Detik) ──
OTP_EXPIRY_SECONDS = 600
OTP_RESEND_COOLDOWN_SECONDS = 60
OTP_MAX_VERIFY_ATTEMPTS = 5
_pending_otp_lock = threading.Lock()
_pending_otp_registrations = {}  # email -> dict


def _hash_otp(email: str, otp_code: str) -> str:
    return hashlib.sha256(f"{email.strip().lower()}:{otp_code.strip()}".encode('utf-8')).hexdigest()


def _cleanup_expired_otps():
    now = time.time()
    with _pending_otp_lock:
        expired = [em for em, rec in _pending_otp_registrations.items() if now > rec.get('expires_at', 0)]
        for em in expired:
            _pending_otp_registrations.pop(em, None)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    lang = session.get('lang', 'id')
    client_ip = _get_client_ip_clean()

    if request.method == 'POST':
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        # 1. Cek apakah sedang dalam masa lockout 1 menit (5x salah password)
        lock_rem = _get_login_lockout_remaining(client_ip, email)
        if lock_rem > 0:
            flash(
                f'Login is temporarily locked due to 5 failed attempts. Please wait {lock_rem} seconds.'
                if lang == 'en'
                else f'Login sementara dibatasi karena 5x salah password. Tunggu {lock_rem} detik lagi.',
                'danger',
            )
            return redirect(url_for('login'))

        # 2. Verifikasi Google reCAPTCHA v2
        ok_captcha, captcha_err = verify_recaptcha(
            request.form.get('g-recaptcha-response', ''),
            request.remote_addr,
        )
        if not ok_captcha:
            flash(captcha_err, 'warning')
            return redirect(url_for('login'))

        # 3. Validasi format & domain Google / Gmail
        ok_em, em_err = validate_google_email(email, lang=lang)
        if not ok_em:
            flash(em_err, 'warning')
            return redirect(url_for('login'))

        user = User.query.filter(User.email.ilike(email)).first() if email else None
        if user and user.check_password(password):
            _clear_login_failures(client_ip, email)
            return _complete_user_login(user, via_google=False)

        record_failed_login(app, 'User', email=email)
        remaining, locked_sec = _record_login_password_failure(client_ip, email)
        if locked_sec > 0:
            flash(
                f'You have reached 5 failed login attempts. Login is locked for 1 minute ({locked_sec}s).'
                if lang == 'en'
                else f'Batas salah password (5/5) telah habis. Login dibatasi selama 1 menit ({locked_sec} detik).',
                'danger',
            )
        else:
            flash(
                f'Invalid email or password. Remaining login attempts: {remaining} of {LOGIN_MAX_ATTEMPTS} left.'
                if lang == 'en'
                else f'Email atau password salah. Sisa batas percobaan login: {remaining} dari {LOGIN_MAX_ATTEMPTS} kali lagi.',
                'danger',
            )
        return redirect(url_for('login'))

    lockout_remaining = _get_login_lockout_remaining(client_ip)
    return render_template('auth/login.html', lockout_remaining=lockout_remaining)


@app.route('/auth/google')
def google_login():
    """Mulai alur Google OAuth 2.0 Authorization Code."""
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    client_id = (app.config.get('GOOGLE_CLIENT_ID') or '').strip()
    client_secret = (app.config.get('GOOGLE_CLIENT_SECRET') or '').strip()
    if not client_id or not client_secret:
        app.logger.error("[OAuth] GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET belum terisi di .env server.")
        lang = session.get('lang', 'id')
        flash(
            'Google sign-in is temporarily unavailable. Please try again later.'
            if lang == 'en'
            else 'Layanan masuk dengan Google sedang tidak tersedia sementara. Silakan coba lagi nanti.',
            'warning',
        )
        return redirect(url_for('login'))

    state = secrets.token_urlsafe(24)
    session['google_oauth_state'] = state
    redirect_uri = (app.config.get('GOOGLE_REDIRECT_URI') or '').strip() or url_for('google_callback', _external=True)

    params = urllib.parse.urlencode({
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': 'openid email profile',
        'state': state,
        'access_type': 'online',
        'prompt': 'select_account',
    })
    return redirect(f'https://accounts.google.com/o/oauth2/v2/auth?{params}')


@app.route('/auth/google/callback')
def google_callback():
    """Callback Google OAuth 2.0: verifikasi state, tukar code -> token, login/daftar otomatis."""
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    lang = session.get('lang', 'id')
    if request.args.get('error'):
        flash(
            'Google sign-in was cancelled or denied.'
            if lang == 'en'
            else 'Login Google dibatalkan atau ditolak.',
            'warning',
        )
        return redirect(url_for('login'))

    expected_state = session.pop('google_oauth_state', None)
    returned_state = request.args.get('state', '')
    code = request.args.get('code', '')
    if not expected_state or not secrets.compare_digest(expected_state, returned_state) or not code:
        flash(
            'Invalid Google OAuth session state. Please try again.'
            if lang == 'en'
            else 'Sesi autentikasi Google tidak valid. Silakan coba lagi.',
            'danger',
        )
        return redirect(url_for('login'))

    client_id = (app.config.get('GOOGLE_CLIENT_ID') or '').strip()
    client_secret = (app.config.get('GOOGLE_CLIENT_SECRET') or '').strip()
    redirect_uri = (app.config.get('GOOGLE_REDIRECT_URI') or '').strip() or url_for('google_callback', _external=True)

    try:
        token_resp = google_api_session.post(
            'https://oauth2.googleapis.com/token',
            data={
                'code': code,
                'client_id': client_id,
                'client_secret': client_secret,
                'redirect_uri': redirect_uri,
                'grant_type': 'authorization_code',
            },
            timeout=10,
        )
        token_data = token_resp.json() if token_resp.ok else {}
        access_token = token_data.get('access_token')
        if not access_token:
            raise ValueError('Missing access_token from Google')

        userinfo_resp = google_api_session.get(
            'https://openidconnect.googleapis.com/v1/userinfo',
            headers={'Authorization': f'Bearer {access_token}'},
            timeout=10,
        )
        info = userinfo_resp.json() if userinfo_resp.ok else {}
    except Exception as exc:
        app.logger.error(f"[OAuth] Gagal verifikasi akun Google: {exc}")
        flash(
            'Unable to sign in with Google right now. Please try again.'
            if lang == 'en'
            else 'Gagal memverifikasi akun Google saat ini. Silakan coba lagi.',
            'danger',
        )
        return redirect(url_for('login'))

    email = (info.get('email') or '').strip().lower()
    email_verified = bool(info.get('email_verified'))
    full_name = (info.get('name') or email.split('@')[0] or 'Verix User').strip()[:120]

    if not email or not email_verified:
        flash(
            'Your Google account email must be verified to sign in.'
            if lang == 'en'
            else 'Email akun Google Anda harus terverifikasi untuk masuk.',
            'danger',
        )
        return redirect(url_for('login'))

    user = User.query.filter(User.email.ilike(email)).first()
    if not user:
        base = re.sub(r'[^a-zA-Z0-9_.-]', '', (email.split('@')[0] or 'user'))[:40] or 'user'
        username = base
        counter = 1
        while User.query.filter_by(username=username).first():
            username = f"{base[:36]}{counter}"
            counter += 1
        user = User(username=username, full_name=full_name, email=email)
        # Set random strong password hash for OAuth-created account
        user.set_password(secrets.token_urlsafe(32) + 'Aa1!')
        db.session.add(user)
        db.session.commit()

    return _complete_user_login(user, via_google=True)


def _is_ajax_request() -> bool:
    return (request.headers.get('X-Requested-With') == 'XMLHttpRequest') or (
        'application/json' in (request.headers.get('Accept') or '')
    )


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    lang = session.get('lang', 'id')
    is_ajax = _is_ajax_request()

    if request.method == 'POST':
        def _fail(msg, cat='warning', redirect_endpoint='register', status=400):
            if is_ajax:
                payload = {'ok': False, 'error': msg, 'category': cat}
                if redirect_endpoint != 'register':
                    payload['redirect_url'] = url_for(redirect_endpoint)
                return jsonify(payload), status
            flash(msg, cat)
            return redirect(url_for(redirect_endpoint))

        ok_captcha, captcha_err = verify_recaptcha(
            request.form.get('g-recaptcha-response', ''),
            request.remote_addr,
        )
        if not ok_captcha:
            return _fail(captcha_err, 'warning')

        name     = request.form.get('name', '').strip()
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        if not name or not email or not password:
            return _fail('All fields are required.' if lang == 'en' else 'Semua field wajib diisi.', 'warning')
        ok_em, em_err = validate_google_email(email, lang=lang)
        if not ok_em:
            return _fail(em_err, 'warning')
        ok_pw, pw_err = validate_strong_password(password, lang=lang)
        if not ok_pw:
            return _fail(pw_err, 'warning')
        if User.query.filter(User.email.ilike(email)).first():
            return _fail(
                'Email is already registered. Please sign in.' if lang == 'en' else 'Email sudah terdaftar. Silakan login.',
                'warning',
                redirect_endpoint='login',
            )

        _cleanup_expired_otps()
        now = time.time()
        with _pending_otp_lock:
            existing = _pending_otp_registrations.get(email)
            if existing and existing.get('resend_available_at', 0) > now:
                wait_sec = int(math.ceil(existing['resend_available_at'] - now))
                session['pending_otp_email'] = email
                info_msg = (
                    f'An OTP was already sent to {email}. Check your Gmail or wait {wait_sec}s to resend.'
                    if lang == 'en'
                    else f'Kode OTP sudah dikirim ke {email}. Cek Gmail Anda atau tunggu {wait_sec} detik untuk kirim ulang.'
                )
                if is_ajax:
                    return jsonify({'ok': True, 'email': email, 'resend_wait': wait_sec, 'message': info_msg})
                flash(info_msg, 'info')
                return redirect(url_for('register', otp='1'))

        otp_code = f"{secrets.randbelow(900000) + 100000}"
        ok_mail, mail_err = send_otp_email(app.config, email, name, otp_code, lang=lang)
        if not ok_mail:
            return _fail(mail_err, 'danger')

        with _pending_otp_lock:
            _pending_otp_registrations[email] = {
                'full_name': name[:120],
                'email': email,
                'password_hash': generate_password_hash(password),
                'otp_hash': _hash_otp(email, otp_code),
                'created_at': now,
                'expires_at': now + OTP_EXPIRY_SECONDS,
                'resend_available_at': now + OTP_RESEND_COOLDOWN_SECONDS,
                'verify_attempts': 0,
            }
        session['pending_otp_email'] = email
        ok_msg = (
            f'A 6-digit OTP code has been sent to {email} by Verix Developer. Please check your inbox or Spam folder.'
            if lang == 'en'
            else f'Kode OTP 6 digit telah dikirim ke {email} oleh Verix Developer. Cek kotak masuk atau folder Spam Gmail Anda.'
        )
        if is_ajax:
            return jsonify({
                'ok': True,
                'email': email,
                'resend_wait': OTP_RESEND_COOLDOWN_SECONDS,
                'message': ok_msg,
            })
        flash(ok_msg, 'success')
        return redirect(url_for('register', otp='1'))

    # GET /register: cek apakah ada sesi OTP pending untuk membuka popup otomatis
    _cleanup_expired_otps()
    pending_email = (session.get('pending_otp_email') or '').strip().lower()
    resend_wait = 0
    otp_modal_open = False
    if pending_email and request.args.get('otp') == '1':
        with _pending_otp_lock:
            rec = _pending_otp_registrations.get(pending_email)
        if rec:
            otp_modal_open = True
            resend_wait = max(0, int(math.ceil(rec['resend_available_at'] - time.time())))
        else:
            session.pop('pending_otp_email', None)
            pending_email = ''

    return render_template(
        'auth/register.html',
        otp_modal_open=otp_modal_open,
        pending_email=pending_email,
        resend_wait=resend_wait,
    )


@app.route('/register/verify-otp', methods=['GET', 'POST'])
def verify_register_otp():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    lang = session.get('lang', 'id')
    is_ajax = _is_ajax_request()

    if request.method == 'GET':
        return redirect(url_for('register', otp='1'))

    email = (session.get('pending_otp_email') or '').strip().lower()
    if not email:
        msg = (
            'OTP verification session not found. Please fill out the registration form first.'
            if lang == 'en'
            else 'Sesi verifikasi OTP tidak ditemukan. Silakan isi formulir pendaftaran terlebih dahulu.'
        )
        if is_ajax:
            return jsonify({'ok': False, 'error': msg, 'expired': True}), 400
        flash(msg, 'warning')
        return redirect(url_for('register'))

    _cleanup_expired_otps()
    now = time.time()
    otp_input = re.sub(r'\D', '', (request.form.get('otp_code') or '').strip())
    if len(otp_input) != 6:
        msg = (
            'Please enter the 6-digit OTP code sent to your Gmail.'
            if lang == 'en'
            else 'Masukkan kode OTP 6 digit yang dikirim ke Gmail Anda.'
        )
        if is_ajax:
            return jsonify({'ok': False, 'error': msg}), 400
        flash(msg, 'warning')
        return redirect(url_for('register', otp='1'))

    with _pending_otp_lock:
        live_rec = _pending_otp_registrations.get(email)
        if not live_rec or now > live_rec.get('expires_at', 0):
            _pending_otp_registrations.pop(email, None)
            session.pop('pending_otp_email', None)
            msg = (
                'OTP has expired. Please register again.'
                if lang == 'en'
                else 'Kode OTP telah kedaluwarsa. Silakan daftar ulang.'
            )
            if is_ajax:
                return jsonify({'ok': False, 'error': msg, 'expired': True}), 400
            flash(msg, 'warning')
            return redirect(url_for('register'))

        if not secrets.compare_digest(_hash_otp(email, otp_input), live_rec['otp_hash']):
            live_rec['verify_attempts'] += 1
            rem_otp = OTP_MAX_VERIFY_ATTEMPTS - live_rec['verify_attempts']
            if rem_otp <= 0:
                _pending_otp_registrations.pop(email, None)
                session.pop('pending_otp_email', None)
                msg = (
                    'Too many invalid OTP attempts. Please register again.'
                    if lang == 'en'
                    else 'Terlalu banyak percobaan OTP salah. Silakan daftar ulang.'
                )
                if is_ajax:
                    return jsonify({'ok': False, 'error': msg, 'expired': True}), 400
                flash(msg, 'danger')
                return redirect(url_for('register'))
            msg = (
                f'Invalid OTP code. Remaining verification attempts: {rem_otp} left.'
                if lang == 'en'
                else f'Kode OTP salah. Sisa percobaan verifikasi: {rem_otp} kali lagi.'
            )
            if is_ajax:
                return jsonify({'ok': False, 'error': msg, 'remaining': rem_otp}), 400
            flash(msg, 'danger')
            return redirect(url_for('register', otp='1'))

        verified_rec = _pending_otp_registrations.pop(email, None)

    session.pop('pending_otp_email', None)

    if User.query.filter(User.email.ilike(email)).first():
        msg = 'Email is already registered. Please sign in.' if lang == 'en' else 'Email sudah terdaftar. Silakan login.'
        flash(msg, 'info')
        if is_ajax:
            return jsonify({'ok': True, 'message': msg, 'redirect_url': url_for('login')})
        return redirect(url_for('login'))

    base = re.sub(r'[^a-zA-Z0-9_.-]', '', (email.split('@')[0] or 'user'))[:40] or 'user'
    username = base
    counter = 1
    while User.query.filter_by(username=username).first():
        username = f"{base[:36]}{counter}"
        counter += 1

    user = User(
        username=username,
        full_name=verified_rec['full_name'],
        email=email,
        password_hash=verified_rec['password_hash'],
    )
    db.session.add(user)
    db.session.commit()
    ok_msg = (
        'Email verified via OTP! Your Verix account is now active, please sign in.'
        if lang == 'en'
        else 'Verifikasi OTP berhasil! Akun Verix Anda sudah aktif, silakan login.'
    )
    flash(ok_msg, 'success')
    if is_ajax:
        return jsonify({'ok': True, 'message': ok_msg, 'redirect_url': url_for('login')})
    return redirect(url_for('login'))


@app.route('/register/resend-otp', methods=['POST'])
def resend_register_otp():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    lang = session.get('lang', 'id')
    is_ajax = _is_ajax_request()
    email = (session.get('pending_otp_email') or '').strip().lower()
    if not email:
        msg = 'OTP session expired. Please register again.' if lang == 'en' else 'Sesi OTP berakhir. Silakan daftar kembali.'
        if is_ajax:
            return jsonify({'ok': False, 'error': msg, 'expired': True}), 400
        return redirect(url_for('register'))

    now = time.time()
    with _pending_otp_lock:
        rec = _pending_otp_registrations.get(email)
        if not rec:
            session.pop('pending_otp_email', None)
            msg = 'OTP session expired. Please register again.' if lang == 'en' else 'Sesi OTP berakhir. Silakan daftar kembali.'
            if is_ajax:
                return jsonify({'ok': False, 'error': msg, 'expired': True}), 400
            flash(msg, 'warning')
            return redirect(url_for('register'))

        if now < rec.get('resend_available_at', 0):
            wait_sec = int(math.ceil(rec['resend_available_at'] - now))
            msg = (
                f'Please wait {wait_sec} seconds before requesting a new OTP.'
                if lang == 'en'
                else f'Tunggu {wait_sec} detik lagi sebelum mengirim ulang kode OTP.'
            )
            if is_ajax:
                return jsonify({'ok': False, 'error': msg, 'resend_wait': wait_sec}), 400
            flash(msg, 'warning')
            return redirect(url_for('register', otp='1'))

        full_name = rec['full_name']

    new_otp = f"{secrets.randbelow(900000) + 100000}"
    ok_mail, mail_err = send_otp_email(app.config, email, full_name, new_otp, lang=lang)
    if not ok_mail:
        if is_ajax:
            return jsonify({'ok': False, 'error': mail_err}), 400
        flash(mail_err, 'danger')
        return redirect(url_for('register', otp='1'))

    with _pending_otp_lock:
        rec = _pending_otp_registrations.get(email)
        if rec:
            rec['otp_hash'] = _hash_otp(email, new_otp)
            rec['expires_at'] = now + OTP_EXPIRY_SECONDS
            rec['resend_available_at'] = now + OTP_RESEND_COOLDOWN_SECONDS
            rec['verify_attempts'] = 0

    ok_msg = (
        f'A new 6-digit OTP code has been sent to {email} by Verix Developer.'
        if lang == 'en'
        else f'Kode OTP baru (6 digit) telah dikirim ulang ke {email} oleh Verix Developer.'
    )
    if is_ajax:
        return jsonify({'ok': True, 'message': ok_msg, 'resend_wait': OTP_RESEND_COOLDOWN_SECONDS})
    flash(ok_msg, 'success')
    return redirect(url_for('register', otp='1'))


@app.route('/logout')
@login_required
def logout():
    was_superadmin = getattr(current_user, 'is_superadmin', False)
    logout_user()
    session.pop('last_website_id', None)
    if was_superadmin:
        return redirect(url_for('superadmin.login'))
    return redirect(url_for('login'))


# ── Routes: Website Management ────────────────────────────────────────────────
@app.route('/websites')
@login_required
def websites():
    user_sites = Website.query.filter_by(user_id=current_user.id).all()
    return render_template('websites/list.html', websites=user_sites)


def _is_forbidden_ip(ip_obj):
    """Periksa apakah IP bersifat privat, loopback, link-local (metadata cloud), multicast, atau reserved."""
    if getattr(ip_obj, 'ipv4_mapped', None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (not ip_obj.is_global)
    )


def validate_public_target_url(raw_url: str, lang: str = 'id'):
    """
    Validasi Anti-SSRF untuk URL target website (pendaftaran, ubah website, & runtime gateway).
    Memblokir skema non-HTTP(S), kredensial tersemat, IP privat/loopback/metadata cloud,
    DNS rebinding ke IP internal, serta self-proxy loop ke domain Verix sendiri.
    """
    try:
        parsed = urllib.parse.urlparse(raw_url)
    except Exception:
        return False, ('Invalid URL format.' if lang == 'en' else 'Format URL tidak valid.')

    if parsed.scheme not in ('http', 'https'):
        return False, (
            'Only http:// and https:// URLs are allowed.'
            if lang == 'en'
            else 'Hanya URL dengan skema http:// atau https:// yang diizinkan.'
        )

    if parsed.username or parsed.password:
        return False, (
            'URLs with embedded credentials are not allowed.'
            if lang == 'en'
            else 'URL yang mengandung kredensial (user:pass@) tidak diizinkan.'
        )

    hostname = (parsed.hostname or '').strip().lower().rstrip('.')
    if not hostname:
        return False, ('Missing target hostname.' if lang == 'en' else 'Hostname tujuan tidak valid.')

    # Cegah self-proxy loop ke domain platform sendiri
    blocked_self_hosts = {'verix.my.id', 'www.verix.my.id'}
    try:
        req_host = (request.host or '').split(':')[0].strip().lower().rstrip('.')
        if req_host and req_host not in ('localhost', '127.0.0.1'):
            blocked_self_hosts.add(req_host)
    except RuntimeError:
        pass
    if hostname in blocked_self_hosts:
        return False, (
            'Cannot register the Verix platform domain itself as a target (proxy loop prevented).'
            if lang == 'en'
            else 'Domain platform Verix sendiri tidak dapat didaftarkan sebagai target (mencegah loop proxy).'
        )

    if app.config.get('ALLOW_PRIVATE_TARGETS', False):
        return True, ''

    # Blokir hostname lokal & metadata cloud
    forbidden_hosts = {'localhost', '0.0.0.0', 'metadata.google.internal', 'metadata', 'ip6-localhost'}
    if (
        hostname in forbidden_hosts
        or hostname.endswith('.localhost')
        or hostname.endswith('.local')
        or hostname.endswith('.internal')
        or hostname.endswith('.arpa')
    ):
        return False, (
            'Local, private, or cloud metadata hostnames are blocked by Anti-SSRF policy.'
            if lang == 'en'
            else 'Hostname lokal, jaringan privat, atau metadata cloud diblokir oleh kebijakan Anti-SSRF.'
        )

    # 1. Cek jika hostname adalah literal IP (IPv4 / IPv6)
    try:
        ip_literal = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip_literal):
            return False, (
                'Private, loopback, or reserved IP addresses are blocked by Anti-SSRF policy.'
                if lang == 'en'
                else 'Alamat IP lokal, privat, loopback, atau metadata cloud diblokir oleh kebijakan Anti-SSRF.'
            )
        return True, ''
    except ValueError:
        pass

    # 2. Resolusi DNS dan validasi SELURUH IP hasil resolusi (cegah DNS rebinding / hex / decimal IP)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, (
            f'Domain "{hostname}" could not be resolved publicly. Please enter an active public website URL.'
            if lang == 'en'
            else f'Domain "{hostname}" tidak dapat diresolusi secara publik. Pastikan memasukkan URL website publik yang aktif.'
        )
    except Exception:
        return False, (
            'Failed to verify target domain DNS.'
            if lang == 'en'
            else 'Gagal memverifikasi DNS domain target.'
        )

    if not addr_infos:
        return False, (
            'Target domain did not resolve to any valid public IP.'
            if lang == 'en'
            else 'Domain target tidak mengarah ke alamat IP publik yang valid.'
        )

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0].split('%')[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, ('Resolved address is invalid.' if lang == 'en' else 'Alamat hasil resolusi DNS tidak valid.')
        if _is_forbidden_ip(resolved_ip):
            return False, (
                'Target domain resolves to a private/internal IP address and is blocked by Anti-SSRF policy.'
                if lang == 'en'
                else 'Domain target mengarah ke alamat IP privat/internal sehingga diblokir oleh kebijakan Anti-SSRF.'
            )

    return True, ''


@app.route('/api/websites/scan-tech', methods=['POST'])
@login_required
def api_scan_website_tech():
    """Scan pasif teknologi/framework website target (dilindungi Anti-SSRF)."""
    from services.tech_scanner import scan_website_tech

    data = request.get_json(silent=True) or {}
    raw_url = (data.get('url') or '').strip()
    lang = session.get('lang', 'id')
    if not raw_url:
        return jsonify({
            'success': False,
            'error': 'URL wajib diisi untuk scan.' if lang != 'en' else 'URL is required for scanning.',
        }), 400
    if not raw_url.startswith(('http://', 'https://')):
        raw_url = 'https://' + raw_url

    result = scan_website_tech(raw_url, validate_public_target_url, lang=lang)
    status = 200 if result.get('success') else 400
    return jsonify(result), status


@app.route('/websites/add', methods=['GET', 'POST'])
@login_required
def add_website():
    # Kebijakan batas website per akun (dikelola oleh Superadmin via max_websites)
    user_sites = Website.query.filter_by(user_id=current_user.id).all()
    max_allowed = current_user.max_websites or 1
    if not getattr(current_user, 'is_superadmin', False) and len(user_sites) >= max_allowed:
        if max_allowed == 1 and len(user_sites) == 1:
            flash('Setiap akun dibatasi memantau 1 website aktif. Anda dialihkan ke halaman ubah website.', 'info')
            return redirect(url_for('edit_website', website_id=user_sites[0].id))
        flash(f'Batas maksimal ({max_allowed} website) untuk akun Anda telah tercapai. Hubungi Superadmin untuk penambahan kuota.', 'warning')
        return redirect(url_for('websites'))

    if request.method == 'POST':
        from urllib.parse import urlparse
        url      = request.form.get('url', '').strip().rstrip('/')
        name     = request.form.get('name', '').strip()
        platform = request.form.get('platform', 'php')

        # Validasi URL
        if not url:
            flash('URL website wajib diisi.', 'danger')
            return redirect(url_for('add_website'))
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        try:
            parsed = urlparse(url)
            if not parsed.netloc:
                raise ValueError
        except Exception:
            flash('Format URL tidak valid. Contoh: https://website-anda.com', 'danger')
            return redirect(url_for('add_website'))

        ok_ssrf, ssrf_err = validate_public_target_url(url, lang=session.get('lang', 'id'))
        if not ok_ssrf:
            flash(ssrf_err, 'danger')
            return redirect(url_for('add_website'))

        # Auto-generate nama dari hostname jika kosong
        if not name:
            name = parsed.netloc.replace('www.', '').split('.')[0].capitalize()

        site = Website(
            user_id    = current_user.id,
            target_url = url,
            name       = name,
            api_key    = Website.generate_api_key(),
            status     = 'Menunggu Konektor',
        )
        db.session.add(site)
        db.session.flush()
        current_user.last_selected_target_id = site.id
        db.session.commit()
        session['last_website_id'] = site.id

        # Arahkan ke Step 2 (Pilih & Konfigurasi Metode Proteksi) sesuai alur 3 langkah
        flash(f'Website {site.name} berhasil didaftarkan! Silakan pilih metode proteksi (Reverse Proxy WAF atau PHP Agent).', 'success')
        return redirect(url_for('website_setup', website_id=site.id))
    return render_template('websites/add.html')


@app.route('/websites/<site_id:website_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_website(website_id):
    """Ubah konfigurasi target website (Nama, URL, Platform, DDoS Threshold)."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()

    if request.method == 'POST':
        from urllib.parse import urlparse
        url      = request.form.get('url', '').strip().rstrip('/')
        name     = request.form.get('name', '').strip()
        ddos_req = request.form.get('ddos_threshold_req')
        ddos_win = request.form.get('ddos_window_sec')

        if not url:
            flash('URL website wajib diisi.', 'danger')
            return redirect(url_for('edit_website', website_id=site.id))

        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        try:
            parsed = urlparse(url)
            if not parsed.netloc:
                raise ValueError
        except Exception:
            flash('Format URL tidak valid. Contoh: https://website-anda.com', 'danger')
            return redirect(url_for('edit_website', website_id=site.id))

        ok_ssrf, ssrf_err = validate_public_target_url(url, lang=session.get('lang', 'id'))
        if not ok_ssrf:
            flash(ssrf_err, 'danger')
            return redirect(url_for('edit_website', website_id=site.id))

        if not name:
            name = parsed.netloc.replace('www.', '').split('.')[0].capitalize()

        # Update properties
        site.name = name
        site.target_url = url
        if ddos_req:
            try:
                site.ddos_threshold_req = max(10, min(10000, int(ddos_req)))
            except ValueError:
                pass
        if ddos_win:
            try:
                site.ddos_window_sec = max(1, min(300, int(ddos_win)))
            except ValueError:
                pass

        db.session.commit()
        _invalidate_site_cache(site.api_key)
        flash(f'Website berhasil diperbarui menjadi "{site.name}" ({site.target_url}).', 'success')
        return redirect(url_for('websites'))

    return render_template('websites/edit.html', site=site)


def _render_cloudflare_worker_script(site, host_url, mode='block'):
    """Render script Cloudflare Worker dengan API Key, endpoint Verix, dan mode blokir/monitor."""
    template_path = os.path.join(app.root_path, 'connectors', 'cloudflare_worker.js')
    with open(template_path, 'r', encoding='utf-8') as f:
        content = f.read()
    clean_mode = 'monitor' if str(mode).strip().lower() == 'monitor' else 'block'
    endpoint = f"{host_url.rstrip('/')}/api/ingest"
    content = content.replace('__VERIX_ENDPOINT__', endpoint)
    content = content.replace('__VERIX_API_KEY__', site.api_key)
    content = content.replace('__VERIX_MODE__', clean_mode)
    return content


@app.route('/websites/<site_id:website_id>/setup')
@login_required
def website_setup(website_id):
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    host_url = request.host_url.rstrip('/')
    worker_script_block = _render_cloudflare_worker_script(site, host_url, mode='block')
    worker_script_monitor = _render_cloudflare_worker_script(site, host_url, mode='monitor')
    parsed_target = urllib.parse.urlparse(site.target_url or '')
    target_host = parsed_target.hostname or 'domain-anda.com'
    return render_template(
        'websites/setup.html',
        site=site,
        worker_script_block=worker_script_block,
        worker_script_monitor=worker_script_monitor,
        target_host=target_host,
    )


@app.route('/websites/<site_id:website_id>/download-worker')
@login_required
def download_cloudflare_worker(website_id):
    """Unduh file verix-cloudflare-worker.js yang sudah siap paste/deploy ke Cloudflare Workers."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    mode = (request.args.get('mode') or 'block').strip().lower()
    content = _render_cloudflare_worker_script(site, request.host_url.rstrip('/'), mode=mode)
    resp = Response(content, mimetype='application/javascript')
    resp.headers['Content-Disposition'] = f'attachment; filename=verix-worker-site-{site.id}.js'
    return resp


@app.route('/websites/<site_id:website_id>/download-guide/<mode>')
@login_required
def download_protection_guide(website_id, mode):
    """Unduh panduan pemasangan step-by-step (PDF) untuk setiap metode proteksi (worker/gateway/agent)."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    clean_mode = (mode or '').strip().lower()
    if clean_mode not in ('worker', 'gateway', 'agent'):
        abort(404)
    worker_mode = (request.args.get('worker_mode') or 'block').strip().lower()
    from services.guide_pdf import build_protection_guide_pdf
    pdf_bytes, filename = build_protection_guide_pdf(
        site=site,
        mode=clean_mode,
        host_url=request.host_url.rstrip('/'),
        worker_mode=worker_mode,
    )
    resp = Response(pdf_bytes, mimetype='application/pdf')
    resp.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/websites/<site_id:website_id>/setup/confirm', methods=['POST'])
@login_required
def confirm_protection_mode(website_id):
    """Konfirmasi dan aktifkan (atau kunci kembali) metode proteksi website."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    mode = (request.form.get('protection_mode') or '').strip().lower()
    lang = session.get('lang', 'id')

    if mode not in ('worker', 'gateway', 'agent', 'unconfigured'):
        flash('Metode proteksi tidak valid.' if lang != 'en' else 'Invalid protection mode.', 'danger')
        return redirect(url_for('website_setup', website_id=site.id))

    site.protection_mode = mode
    if mode == 'worker':
        if site.status == 'Menunggu Konektor':
            site.status = 'Terhubung'
        flash(
            f'Metode Proteksi Cloudflare Worker berhasil dikonfirmasi untuk {site.name}! Pastikan script Worker dan Route sudah aktif di Cloudflare Dashboard.'
            if lang != 'en'
            else f'Cloudflare Worker Edge Protection confirmed for {site.name}! Ensure your Worker script and Route are active in Cloudflare Dashboard.',
            'success',
        )
    elif mode == 'gateway':
        if site.status == 'Menunggu Konektor':
            site.status = 'Terhubung'
        flash(
            f'Metode Proteksi Reverse Proxy WAF berhasil dikonfirmasi & diaktifkan untuk {site.name}! URL Gateway kini terbuka.'
            if lang != 'en'
            else f'Reverse Proxy WAF confirmed & activated for {site.name}! Your Gateway URL is now unlocked.',
            'success',
        )
    elif mode == 'agent':
        flash(
            f'Metode Proteksi PHP Security Agent berhasil dikonfirmasi untuk {site.name}! Pastikan nids_agent.php sudah terpasang di server target.'
            if lang != 'en'
            else f'PHP Security Agent mode confirmed for {site.name}! Ensure nids_agent.php is installed on your target server.',
            'success',
        )
    else:
        site.status = 'Menunggu Konektor'
        flash(
            f'Metode proteksi untuk {site.name} dinonaktifkan & URL Gateway dikunci kembali.'
            if lang != 'en'
            else f'Protection deactivated for {site.name} & Gateway URL locked.',
            'warning',
        )

    db.session.commit()
    return redirect(url_for('website_setup', website_id=site.id))


@app.route('/websites/<site_id:website_id>/download-agent')
@login_required
def download_php_agent(website_id):
    """Men-generate file nids_agent.php yang sudah langsung terisi API Key dan Server URL website ini."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()

    template_path = os.path.join(app.root_path, 'connectors', 'nids_agent.php')
    if not os.path.exists(template_path):
        template_path = os.path.join(app.root_path, 'static', 'connectors', 'nids_agent.php')

    with open(template_path, 'r', encoding='utf-8') as f:
        content = f.read()

    host_url = request.host_url.rstrip('/')
    content = content.replace("define('NIDS_SERVER_URL', 'http://127.0.0.1:5000');", f"define('NIDS_SERVER_URL', '{host_url}');")
    content = content.replace("define('NIDS_API_KEY', 'MASUKKAN_API_KEY_ANDA_DISINI');", f"define('NIDS_API_KEY', '{site.api_key}');")

    from flask import Response
    resp = Response(content, mimetype='application/x-httpd-php')
    resp.headers["Content-Disposition"] = "attachment; filename=nids_agent.php"
    return resp


@app.route('/websites/<site_id:website_id>/delete', methods=['POST'])
@login_required
def delete_website(website_id):
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    site_name = site.name
    db.session.delete(site)
    db.session.commit()
    if session.get('last_website_id') == website_id:
        session.pop('last_website_id', None)
    flash(f'Website "{site_name}" berhasil dihapus.', 'info')
    return redirect(url_for('websites'))


# ── Routes: Dashboard ─────────────────────────────────────────────────────────
@app.route('/dashboard/<site_id:website_id>')
@login_required
def dashboard(website_id):
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    session['last_website_id'] = website_id  # simpan untuk auto-redirect
    current_user.last_selected_target_id = website_id
    db.session.commit()

    recent_alerts = Alert.query.filter_by(website_id=website_id)\
                               .order_by(Alert.created_at.desc()).limit(200).all()
    metrics = TrafficMetric.query.filter_by(website_id=website_id)\
                                 .order_by(TrafficMetric.timestamp.desc()).limit(60).all()

    # Hitung statistik dari SELURUH alert website ini di database (bukan hanya potongan 30 baris terakhir)
    type_counts = db.session.query(Alert.attack_type, db.func.count(Alert.id))\
                            .filter(Alert.website_id == website_id)\
                            .group_by(Alert.attack_type).all()
    stat_total = sum(cnt for _, cnt in type_counts)
    stat_ddos = sum(cnt for t, cnt in type_counts if any(k in (t or '').lower() for k in ['ddos', 'dos', 'hulk', 'portscan', 'slowloris']))
    stat_xss = sum(cnt for t, cnt in type_counts if 'xss' in (t or '').lower())
    stat_sqli = sum(cnt for t, cnt in type_counts if 'sql' in (t or '').lower())
    stat_other = max(0, stat_total - (stat_ddos + stat_xss + stat_sqli))

    # Precalculate stats to pass to template cleanly (avoids complex Jinja in HTML/JS)
    last_ts = int(recent_alerts[0].created_at.timestamp()) if recent_alerts else 0
    last_alert_id = recent_alerts[0].id if recent_alerts else 0

    return render_template('dashboard/index.html',
                           site=site,
                           alerts=recent_alerts,
                           metrics=metrics,
                           last_ts=last_ts,
                           last_alert_id=last_alert_id,
                           stat_total=stat_total,
                           stat_ddos=stat_ddos,
                           stat_xss=stat_xss,
                           stat_sqli=stat_sqli,
                           stat_other=stat_other)


# ── Routes: Dedicated Detection Pages (DDoS & Serangan Web) ────────────────────
@app.route('/detection/ddos/<site_id:website_id>', methods=['GET', 'POST'])
@login_required
def ddos_detection(website_id):
    """Halaman khusus Analisis & Mitigasi Serangan Volumetrik / DDoS & Flow Jaringan."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()

    if request.method == 'POST':
        try:
            threshold = int(request.form.get('ddos_threshold_req', 100))
            window = int(request.form.get('ddos_window_sec', 10))
            site.ddos_threshold_req = max(10, min(10000, threshold))
            site.ddos_window_sec = max(1, min(300, window))
            db.session.commit()
            _invalidate_site_cache(site.api_key)
            flash(f'Pengaturan Rate Limiter berhasil disimpan (Maks {site.ddos_threshold_req} req / {site.ddos_window_sec} detik).', 'success')
        except ValueError:
            flash('Nilai ambang batas tidak valid.', 'danger')
        return redirect(url_for('ddos_detection', website_id=website_id))

    flow_filter = (
        (Alert.attack_type.ilike('%DDoS%')) |
        (Alert.attack_type.ilike('%DoS%')) |
        (Alert.attack_type.ilike('%PortScan%')) |
        (Alert.attack_type.ilike('%Patator%'))
    )
    flow_alerts = Alert.query.filter(
        Alert.website_id == website_id,
        flow_filter
    ).order_by(Alert.created_at.desc()).limit(200).all()

    flow_counts = db.session.query(Alert.attack_type, db.func.count(Alert.id))\
                            .filter(Alert.website_id == website_id, flow_filter)\
                            .group_by(Alert.attack_type).all()
    count_ddos = sum(cnt for t, cnt in flow_counts if 'ddos' in (t or '').lower())
    count_dos_hulk = sum(cnt for t, cnt in flow_counts if 'hulk' in (t or '').lower())
    count_portscan = sum(cnt for t, cnt in flow_counts if 'portscan' in (t or '').lower())
    count_slowloris = sum(cnt for t, cnt in flow_counts if 'slowloris' in (t or '').lower())

    return render_template('dashboard/ddos.html',
                           site=site,
                           alerts=flow_alerts,
                           count_ddos=count_ddos,
                           count_dos_hulk=count_dos_hulk,
                           count_portscan=count_portscan,
                           count_slowloris=count_slowloris)


@app.route('/api/ddos/reset-rate/<site_id:website_id>', methods=['POST'])
@login_required
def api_ddos_reset_rate(website_id):
    """Mereset cache memori sliding-window IP rate limiter untuk website ini."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    ddos_detector.reset_website_history(site.id)
    live_sniffer.clear_temp_bans(site.id)
    return jsonify({
        'success': True,
        'message': f'Riwayat rate limit untuk target "{site.name}" berhasil direset bersih.'
    })


@app.route('/detection/web-attack/<site_id:website_id>')
@login_required
def web_attack_detection(website_id):
    """Halaman khusus Deteksi & Inspeksi Muatan Serangan Web (Layer 7: SQLi & XSS)."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()

    web_filter = (
        (Alert.attack_type.ilike('%SQL%')) |
        (Alert.attack_type.ilike('%XSS%')) |
        (Alert.attack_type.ilike('%Injection%')) |
        (Alert.attack_type.ilike('%Traversal%')) |
        (Alert.attack_type.ilike('%SSTI%')) |
        (Alert.attack_type.ilike('%SSRF%')) |
        (Alert.attack_type.ilike('%Brute Force%')) |
        (Alert.attack_type.ilike('%Web Attack%'))
    )
    web_alerts = Alert.query.filter(
        Alert.website_id == website_id,
        web_filter
    ).order_by(Alert.created_at.desc()).limit(200).all()

    web_counts = db.session.query(Alert.attack_type, db.func.count(Alert.id))\
                           .filter(Alert.website_id == website_id, web_filter)\
                           .group_by(Alert.attack_type).all()
    web_total = sum(cnt for _, cnt in web_counts)
    count_sqli = sum(cnt for t, cnt in web_counts if 'sql' in (t or '').lower())
    count_xss = sum(cnt for t, cnt in web_counts if 'xss' in (t or '').lower())
    count_other = max(0, web_total - (count_sqli + count_xss))

    return render_template('dashboard/web_attack.html',
                           site=site,
                           alerts=web_alerts,
                           count_sqli=count_sqli,
                           count_xss=count_xss,
                           count_other=count_other)


@app.route('/api/test-payload', methods=['POST'])
@login_required
def api_test_payload():
    """Menguji muatan teks (URI/parameter) secara interaktif dengan web attack detector."""
    from detectors.web_attack_detector import web_attack_detector
    data = request.get_json(silent=True) or {}
    payload = data.get('payload', '').strip()
    if not payload:
        return jsonify({'error': 'Payload tidak boleh kosong'}), 400

    is_attack, label, desc, conf, sample = web_attack_detector.inspect_request(payload)
    return jsonify({
        'is_attack': is_attack,
        'label': label,
        'description': desc,
        'confidence': round(conf, 1),
        'sample': sample,
        'payload_input': payload
    })


# ── Routes: Alert API ─────────────────────────────────────────────────────────
@app.route('/api/alerts/<site_id:website_id>')
@login_required
def api_alerts(website_id):
    """Endpoint polling alert terbaru (live update via JS)"""
    if not getattr(current_user, 'is_superadmin', False):
        Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    else:
        Website.query.get_or_404(website_id)
    since_id = request.args.get('since_id', 0, type=int)
    since = request.args.get('since', 0, type=float)
    query = Alert.query.filter(Alert.website_id == website_id)
    if since_id > 0:
        query = query.filter(Alert.id > since_id)
    elif since > 0:
        query = query.filter(Alert.created_at > datetime.fromtimestamp(since))
    alerts = query.order_by(Alert.id.desc()).limit(50).all()
    return jsonify([{
        'id': a.id,
        'type': a.attack_type,
        'severity': a.severity,
        'status': a.status,
        'source_ip': a.source_ip,
        'target_endpoint': a.target_endpoint,
        'payload_sample': a.payload_sample,
        'pattern_detected': a.pattern_detected,
        'detail': a.detail,
        'created_at': (a.created_at.isoformat() + 'Z') if (a.created_at and a.created_at.tzinfo is None) else (a.created_at.isoformat() if a.created_at else '')
    } for a in alerts])


# -- Fast In-Memory Site Cache & Async DB Writer for /api/ingest (< 10ms WAF response) --
import queue as _queue

_INGEST_SITE_CACHE = {}  # api_key -> dict(id, name, is_suspended, monitoring_enabled, ...)
_INGEST_SITE_CACHE_LOCK = threading.Lock()
_INGEST_SITE_CACHE_TTL = 5.0  # seconds (sync cepat lintas worker Gunicorn)
_INGEST_DDOS_DEDUP = {}  # (site_id, ip) -> last_alert_ts
_INGEST_DB_QUEUE = _queue.Queue(maxsize=2000)
_INGEST_WRITER_STARTED = False
_INGEST_WRITER_LOCK = threading.Lock()


def _invalidate_site_cache(api_key=None):
    with _INGEST_SITE_CACHE_LOCK:
        if api_key:
            _INGEST_SITE_CACHE.pop(api_key, None)
        else:
            _INGEST_SITE_CACHE.clear()


def _get_cached_site_for_ingest(api_key):
    now_ts = time.time()
    with _INGEST_SITE_CACHE_LOCK:
        cached = _INGEST_SITE_CACHE.get(api_key)
        if cached and (now_ts - cached['cached_at']) < _INGEST_SITE_CACHE_TTL:
            return cached

    site = Website.query.filter_by(api_key=api_key).first()
    if not site:
        return None
    snap = {
        'id': site.id,
        'api_key': site.api_key,
        'name': site.name,
        'is_suspended': bool(getattr(site, 'is_suspended', False)),
        'monitoring_enabled': bool(getattr(site, 'monitoring_enabled', True)),
        'ddos_threshold_req': int(site.ddos_threshold_req or 100),
        'ddos_window_sec': int(site.ddos_window_sec or 10),
        'exclude_destination_port': bool(site.exclude_destination_port),
        'cached_at': now_ts,
    }
    with _INGEST_SITE_CACHE_LOCK:
        _INGEST_SITE_CACHE[api_key] = snap
    return snap


def _persist_ingest_payload(job):
    """Persists Alert, LogEntry, TrafficMetric, and Site counters cleanly in DB."""
    try:
        with app.app_context():
            site = db.session.get(Website, job['site_id'])
            if not site:
                return None
            site.last_ping_at = job['now']
            if site.status == 'Menunggu Konektor':
                site.status = 'Terhubung'
            site.total_requests_received = (site.total_requests_received or 0) + 1

            alert_obj = None
            alert_data = job.get('alert_data')
            if alert_data:
                alert_obj = Alert(
                    website_id=site.id,
                    attack_type=alert_data['attack_type'],
                    severity=alert_data['severity'],
                    status=alert_data['status'],
                    source_ip=alert_data['source_ip'],
                    target_endpoint=alert_data['target_endpoint'],
                    payload_sample=alert_data['payload_sample'],
                    pattern_detected=alert_data['pattern_detected'],
                    confidence_score=alert_data['confidence_score'],
                    detector_source=alert_data['detector_source'],
                    notes=alert_data['notes'],
                )
                db.session.add(alert_obj)
                db.session.flush()
                site.status = 'Serangan Aktif'
                site.total_alerts_count = (site.total_alerts_count or 0) + 1

            log_data = job.get('log_data')
            if log_data:
                db.session.add(LogEntry(
                    website_id=site.id,
                    alert_id=alert_obj.id if alert_obj else None,
                    ip_address=log_data['ip_address'],
                    http_method=log_data['http_method'],
                    request_uri=log_data['request_uri'],
                    status_code=log_data['status_code'],
                    user_agent=log_data['user_agent'],
                    is_suspicious=log_data['is_suspicious'],
                    attack_label=log_data['attack_label'],
                    confidence=log_data['confidence'],
                ))

            metric_data = job.get('metric_data')
            if metric_data:
                db.session.add(TrafficMetric(
                    website_id=site.id,
                    timestamp=job['now'],
                    request_count=1,
                    suspicious_count=metric_data['suspicious_count'],
                    unique_ips=1,
                    current_rps=metric_data['current_rps'],
                ))

            db.session.commit()

            if alert_obj:
                try:
                    TelegramService.send_alert_notification_async(site.owner, site, alert_obj)
                except Exception:
                    pass
            return alert_obj.id if alert_obj else None
    except Exception as e:
        try:
            db.session.rollback()
        except Exception:
            pass
        app.logger.warning(f'[IngestAsyncDB] Write failed: {e}')
        return None


def _ingest_db_writer_loop():
    while True:
        job = _INGEST_DB_QUEUE.get()
        try:
            _persist_ingest_payload(job)
        finally:
            _INGEST_DB_QUEUE.task_done()


def _ensure_ingest_writer():
    global _INGEST_WRITER_STARTED
    if _INGEST_WRITER_STARTED:
        return
    with _INGEST_WRITER_LOCK:
        if not _INGEST_WRITER_STARTED:
            t = threading.Thread(target=_ingest_db_writer_loop, daemon=True, name='verix-ingest-db')
            t.start()
            _INGEST_WRITER_STARTED = True


# ── Routes: Ingest API (Konektor Plugin WP / PHP Agent / VPS) ──────────────────
@app.route('/api/ingest', methods=['POST'])
def api_ingest():
    """
    Menerima log request dari konektor (Cloudflare Worker / WordPress / PHP Agent).
    Evaluasi 3 lapis (Rate Limiter, Web Attack ML, CICIDS Flow + Edge Auto-Ban) berjalan
    di RAM (< 10ms) agar Cloudflare Worker tidak pernah timeout; penulisan DB dilakukan
    secara asinkron di background thread.
    """
    from detectors.cicids_flow_detector import flow_detector

    # 1. Validasi API Key (dari RAM cache agar 0ms DB overhead)
    api_key = request.headers.get('X-NIDS-KEY')
    data = request.get_json(silent=True) or {}
    if not api_key:
        api_key = data.get('api_key') or request.form.get('api_key')

    if not api_key:
        return jsonify({'error': 'Missing API key'}), 401

    site_cfg = _get_cached_site_for_ingest(api_key)
    if not site_cfg:
        return jsonify({'error': 'Invalid API key'}), 403
    if site_cfg['is_suspended']:
        return jsonify({'error': 'Website telemetry suspended by Superadmin'}), 403
    if not site_cfg['monitoring_enabled']:
        return jsonify({
            'status': 'paused',
            'blocked': False,
            'block_status': 200,
            'verdict': 'BENIGN',
            'alert_created': False,
            'monitoring_enabled': False,
            'message': 'Monitoring paused by website owner'
        }), 200

    site_id = site_cfg['id']
    now = datetime.utcnow()

    # Extract log details
    ip = data.get('ip_address') or data.get('ip') or request.form.get('ip') or request.remote_addr or '127.0.0.1'
    method = (data.get('method') or request.form.get('method') or 'GET').upper()
    uri = data.get('uri') or data.get('request_uri') or request.form.get('uri') or '/'
    user_agent = data.get('user_agent') or request.form.get('user_agent') or ''
    post_body = data.get('post_body') or request.form.get('post_body') or ''
    status_code = int(data.get('status_code') or request.form.get('status_code') or 200)
    response_size = int(data.get('response_size') or data.get('bytes_sent') or 0)
    response_time_ms = float(data.get('response_time_ms') or 0.0)
    action_mode = (data.get('action_mode') or 'monitor').strip().lower()
    connector_source = (data.get('connector_source') or '').strip().lower()
    is_block_mode = (action_mode == 'block')
    src_prefix = 'CF Edge ' if connector_source == 'cloudflare_worker' else ''

    # 0. Cek Edge Temp-Ban aktif dari LiveTrafficSniffer (blokir nyata 429)
    is_temp_banned, ban_reason = live_sniffer.is_ip_banned(site_id, ip)
    if is_temp_banned and is_block_mode:
        return jsonify({
            'status': 'ok',
            'verdict': f'{ban_reason} (Auto-Blocked)',
            'blocked': True,
            'block_status': 429,
            'layers': {
                'ddos_rate_limiter': True,
                'web_attack_ml': False,
                'cicids_flow_model': True,
            },
            'alert_created': False,
            'alert_id': None
        })

    # Ingest ke Live Traffic Sniffer & Flow Aggregator
    pkg_len = max(len(uri) + len(post_body) + 64, 64)
    live_sniffer.ingest_packet(
        src_ip=ip,
        dst_ip='127.0.0.1',
        src_port=54321,
        dst_port=5000,
        protocol='TCP',
        length=pkg_len,
        flags='P' if method == 'POST' else 'S',
        window=64240,
        website_id=site_id
    )

    # -- LAYER 1: Deteksi DDoS (Rate Limiting) --
    current_rps = ddos_detector.record_request(site_id, ip)
    is_ddos, ddos_rate, ddos_conf = ddos_detector.evaluate_ip_rate(
        site_id, ip, threshold_req=site_cfg['ddos_threshold_req'], window_sec=site_cfg['ddos_window_sec']
    )

    # -- LAYER 2: Deteksi Web Attack (SQLi & XSS via Regex + Text Model) --
    is_web_attack, attack_type, pattern_desc, conf_score, payload_sample = web_attack_detector.inspect_request(
        uri=uri, method=method, post_body=post_body
    )

    # -- LAYER 3: CICIDS2017 Flow Model --
    is_flow_attack = False
    flow_label = 'BENIGN'
    flow_conf = 0.0

    try:
        uri_len = len(uri)
        body_len = len(post_body)
        is_post = 1 if method == 'POST' else 0
        is_suspicious_ua = 1 if any(k in user_agent.lower() for k in ['sqlmap','nikto','nmap','masscan','zgrab','curl/','python-requests','bot','scan']) else 0

        has_elevated_flow = (ddos_rate >= 10) or (current_rps >= 3.0) or (is_suspicious_ua and ddos_rate >= 5)
        if has_elevated_flow:
            est_flow_duration = max(response_time_ms * 1000, 1.0)
            est_flow_pkts_s = current_rps * 5.0
            est_pkt_len_mean = max(uri_len + body_len, 64)
            est_pkt_len_max = max(est_pkt_len_mean * 1.5, 100)
            est_syn_flags = min(int(current_rps / 2), 20) if is_post == 0 else 0
            est_init_win = 64240 if not is_suspicious_ua else 512
            est_ack_flags = 1

            flow_features = {
                'Destination Port':        443 if 'https' in uri.lower() else 80,
                'Flow Duration':           est_flow_duration,
                'Total Fwd Packets':       max(1, int(current_rps)),
                'Total Backward Packets':  1,
                'Flow Bytes/s':            max((uri_len + body_len + response_size) / max(response_time_ms/1000, 0.001), 0),
                'Flow Packets/s':          est_flow_pkts_s,
                'Packet Length Mean':      est_pkt_len_mean,
                'Packet Length Std':       max(est_pkt_len_max - est_pkt_len_mean, 0.0),
                'Flow IAT Mean':           max(1000.0 / max(current_rps, 0.01), 1),
                'Flow IAT Std':            50.0 if is_suspicious_ua else 200.0,
                'SYN Flag Count':          est_syn_flags,
                'ACK Flag Count':          est_ack_flags,
                'Average Packet Size':     est_pkt_len_mean,
                'PSH Flag Count':          is_post,
                'Init_Win_bytes_forward':  est_init_win,
            }

            flow_result = flow_detector.predict_flow(
                flow_features,
                exclude_dest_port=site_cfg['exclude_destination_port']
            )
            if flow_result.get('is_attack'):
                flow_label = flow_result.get('primary_label', 'Anomaly')
                flow_conf = flow_result.get('confidence', 85.0)
                if flow_conf >= 85.0:
                    is_flow_attack = True
    except Exception:
        pass

    # -- Susun payload Alert / Log / Metric secara in-memory (0ms DB latency) --
    alert_data = None
    norm_type = 'BENIGN'
    now_ts = time.time()

    if is_ddos:
        norm_type = 'DDoS'
        dedup_key = (site_id, ip)
        last_ts = _INGEST_DDOS_DEDUP.get(dedup_key, 0.0)
        if (now_ts - last_ts) >= 30.0:
            _INGEST_DDOS_DEDUP[dedup_key] = now_ts
            alert_data = {
                'attack_type': 'DDoS',
                'severity': 'Kritis',
                'status': 'Diblokir' if is_block_mode else 'Terdeteksi',
                'source_ip': ip,
                'target_endpoint': uri[:250],
                'payload_sample': f"Lonjakan trafik: {ddos_rate} request dalam {site_cfg['ddos_window_sec']} detik (RPS: {current_rps:.1f})",
                'pattern_detected': f"HTTP Flood Rate Limit Exceeded ({ddos_rate} reqs)",
                'confidence_score': ddos_conf,
                'detector_source': f'{src_prefix}Layer 1 - Rate Limiter + CICIDS Flow',
                'notes': f'Lonjakan request per IP melebihi ambang batas aman. Flow model: {flow_label} ({flow_conf:.0f}%).'
            }

    elif is_web_attack:
        norm_type = 'XSS' if 'XSS' in attack_type else ('SQL Injection' if 'SQL' in attack_type else attack_type)
        alert_data = {
            'attack_type': norm_type,
            'severity': 'Kritis' if 'SQL' in norm_type else 'Peringatan',
            'status': 'Diblokir' if is_block_mode else 'Terdeteksi',
            'source_ip': ip,
            'target_endpoint': uri[:250],
            'payload_sample': payload_sample[:250],
            'pattern_detected': pattern_desc[:200],
            'confidence_score': conf_score,
            'detector_source': f'{src_prefix}Layer 2 - Regex + Text ML',
            'notes': f'Terdeteksi upaya eksploitasi {norm_type} pada endpoint {uri}. Flow model: {flow_label} ({flow_conf:.0f}%).'
        }

    elif is_flow_attack:
        if 'DDoS' in flow_label or 'DoS' in flow_label or 'Bot' in flow_label:
            norm_type = 'DDoS'
            severity = 'Kritis'
        elif 'SQL' in flow_label:
            norm_type = 'SQL Injection'
            severity = 'Kritis'
        elif 'XSS' in flow_label:
            norm_type = 'XSS'
            severity = 'Peringatan'
        elif 'PortScan' in flow_label:
            norm_type = 'PortScan'
            severity = 'Tinggi'
        elif 'Brute' in flow_label or 'Patator' in flow_label:
            norm_type = 'Brute Force'
            severity = 'Tinggi'
        elif 'Heartbleed' in flow_label or 'Infiltration' in flow_label:
            norm_type = flow_label
            severity = 'Kritis'
        else:
            norm_type = flow_label
            severity = 'Peringatan'

        alert_data = {
            'attack_type': norm_type,
            'severity': severity,
            'status': 'Diblokir' if is_block_mode else 'Terdeteksi',
            'source_ip': ip,
            'target_endpoint': uri[:250],
            'payload_sample': f"Flow anomaly dari {ip} | RPS: {current_rps:.1f} | Method: {method}",
            'pattern_detected': f"CICIDS2017 Model: {flow_label} (confidence: {flow_conf:.1f}%)",
            'confidence_score': flow_conf,
            'detector_source': f'{src_prefix}Layer 3 - CICIDS2017 XGBoost/RF',
            'notes': f'Terdeteksi oleh model ML terlatih CICIDS2017. Label: {flow_label}.'
        }

    is_any_attack = (is_ddos or is_web_attack or is_flow_attack)
    effective_status = (429 if is_ddos else 403) if (is_any_attack and is_block_mode) else status_code

    db_job = {
        'site_id': site_id,
        'now': now,
        'alert_data': alert_data,
        'log_data': {
            'ip_address': ip,
            'http_method': method,
            'request_uri': uri,
            'status_code': effective_status,
            'user_agent': user_agent[:250],
            'is_suspicious': is_any_attack,
            'attack_label': norm_type if is_any_attack else 'BENIGN',
            'confidence': (conf_score if is_web_attack else (ddos_conf if is_ddos else (flow_conf if is_flow_attack else 0.0))),
        },
        'metric_data': {
            'suspicious_count': (1 if is_any_attack else 0),
            'current_rps': current_rps,
        }
    }

    alert_id_out = None
    if app.config.get('TESTING') or request.args.get('sync') == '1':
        alert_id_out = _persist_ingest_payload(db_job)
    else:
        _ensure_ingest_writer()
        try:
            _INGEST_DB_QUEUE.put_nowait(db_job)
        except _queue.Full:
            pass

    verdict = norm_type if is_any_attack else 'BENIGN'
    return jsonify({
        'status': 'ok',
        'verdict': verdict,
        'blocked': bool(is_any_attack and is_block_mode),
        'block_status': (429 if is_ddos else 403) if is_any_attack else 200,
        'layers': {
            'ddos_rate_limiter': is_ddos,
            'web_attack_ml': is_web_attack,
            'cicids_flow_model': is_flow_attack,
        },
        'alert_created': alert_data is not None,
        'alert_id': alert_id_out
    })


# ── Routes: Simulation / Attack Demo ──────────────────────────────────────────
@app.route('/api/simulate/<site_id:website_id>', methods=['POST'])
@login_required
def simulate_attack(website_id):
    """
    Memudahkan demo/pengujian deteksi NIDS:
    Memicu simulasi SQLi, XSS, DDoS, atau Ping bersih langsung ke /api/ingest.
    """
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    data = request.get_json(silent=True) or {}
    sim_type = data.get('type', 'sqli')

    test_ip = f"198.51.100.{secrets.randbelow(150) + 10}"

    if sim_type == 'sqli':
        payload = {
            'api_key': site.api_key,
            'ip_address': test_ip,
            'method': 'GET',
            'request_uri': "/wp-login.php?user=admin' UNION SELECT 1,2,password FROM wp_users--",
            'user_agent': 'sqlmap/1.6#stable (https://sqlmap.org)',
            'status_code': 200
        }
        with app.test_client() as client:
            resp = client.post('/api/ingest', json=payload)
            res_data = resp.get_json()
        return jsonify({'message': 'Simulasi SQL Injection berhasil dikirim.', 'result': res_data})

    elif sim_type == 'xss':
        payload = {
            'api_key': site.api_key,
            'ip_address': test_ip,
            'method': 'POST',
            'request_uri': "/search?q=<script>alert(document.cookie)</script>",
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
            'post_body': "comment=<svg onload=alert('XSS')>",
            'status_code': 200
        }
        with app.test_client() as client:
            resp = client.post('/api/ingest', json=payload)
            res_data = resp.get_json()
        return jsonify({'message': 'Simulasi XSS Attack berhasil dikirim.', 'result': res_data})

    elif sim_type == 'ddos':
        # Simulasikan lonjakan request dari IP yang sama untuk melebihi threshold
        results = []
        with app.test_client() as client:
            # Kirim request melampaui ddos_threshold_req
            threshold = site.ddos_threshold_req or 50
            for i in range(min(110, threshold + 5)):
                payload = {
                    'api_key': site.api_key,
                    'ip_address': test_ip,
                    'method': 'GET',
                    'request_uri': f"/api/endpoint?req={i}",
                    'user_agent': 'DDoS-Botnet/3.0',
                    'status_code': 200
                }
                resp = client.post('/api/ingest', json=payload)
                results.append(resp.get_json())
        return jsonify({'message': f'Simulasi DDoS Flood ({len(results)} request cepat) berhasil dikirim dari {test_ip}.', 'count': len(results)})

    else:
        # Ping normal
        payload = {
            'api_key': site.api_key,
            'ip_address': test_ip,
            'method': 'GET',
            'request_uri': "/home",
            'user_agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
            'status_code': 200
        }
        with app.test_client() as client:
            resp = client.post('/api/ingest', json=payload)
            res_data = resp.get_json()
        return jsonify({'message': 'Ping trafik normal berhasil dikirim.', 'result': res_data})


# ── Routes: Reverse Proxy WAF Gateway (Zero-Code-Touch) ──────────────────────
HOP_BY_HOP_HEADERS = {
    'connection', 'keep-alive', 'proxy-authenticate', 
    'proxy-authorization', 'te', 'trailers', 'transfer-encoding', 'upgrade'
}

# HTTP Client Session dengan Connection Pooling untuk WAF Gateway
gateway_session = requests.Session()
adapter = requests.adapters.HTTPAdapter(pool_connections=25, pool_maxsize=25, max_retries=1)
gateway_session.mount('http://', adapter)
gateway_session.mount('https://', adapter)

@app.route('/gateway/<site_id:website_id>', defaults={'subpath': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
@app.route('/gateway/<site_id:website_id>/', defaults={'subpath': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
@app.route('/gateway/<site_id:website_id>/<path:subpath>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
def proxy_gateway(website_id, subpath):
    site = Website.query.get_or_404(website_id)
    if getattr(site, 'is_suspended', False):
        return render_template(
            'gateway_blocked.html',
            reason='Website Ditangguhkan Sementara oleh Administrator Platform',
            ip=request.remote_addr or '127.0.0.1',
            uri=f'/{subpath}',
            payload=None
        ), 403

    if not getattr(site, 'is_gateway_unlocked', False):
        return render_template(
            'gateway_blocked.html',
            status_code=403,
            reason='WAF Gateway Terkunci - Pemilik website belum mengonfirmasi Metode Proteksi (Reverse Proxy WAF).',
            ip=request.headers.get('X-Forwarded-For', request.remote_addr or '127.0.0.1').split(',')[0].strip(),
            uri=f'/{subpath}',
            payload=None
        ), 403

    # Mode Full Custom Domain via Cloudflare Tunnel + Nginx (tanpa prefix /gateway/<id>/)
    # Nginx mengirim header X-Verix-Custom-Domain yang cocok persis dengan Host domain target.
    raw_custom_domain = (request.headers.get('X-Verix-Custom-Domain') or '').strip().lower()
    req_host_only = (request.host or '').split(':')[0].strip().lower()
    custom_domain = ''
    if (
        raw_custom_domain
        and raw_custom_domain == req_host_only
        and raw_custom_domain not in ('verix.my.id', 'www.verix.my.id', 'localhost', '127.0.0.1')
        and re.match(r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$', raw_custom_domain)
    ):
        custom_domain = raw_custom_domain
    public_origin = f"{request.scheme}://{custom_domain}" if custom_domain else ''

    origin_base = (site.target_url or 'http://127.0.0.1:8000').rstrip('/')

    # Runtime Anti-SSRF Check (cegah DNS rebinding & akses target internal/metadata via Gateway)
    ok_gw_ssrf, gw_ssrf_err = validate_public_target_url(origin_base, lang=session.get('lang', 'id'))
    if not ok_gw_ssrf:
        return render_template(
            'gateway_blocked.html',
            status_code=403,
            reason=gw_ssrf_err,
            ip=request.headers.get('X-Forwarded-For', request.remote_addr or '127.0.0.1').split(',')[0].strip(),
            uri=f'/{subpath}',
            payload=None,
        ), 403
    
    # Normalisasi host localhost -> 127.0.0.1 untuk mencegah IPv6 ::1 lookup delay/timeout di Windows
    backend_origin = re.sub(r'://localhost(?=[:/]|$)', '://127.0.0.1', origin_base, flags=re.IGNORECASE)
    
    # Rekonstruksi URL target asli
    target_url = f"{backend_origin}/{subpath}"
    raw_qs = request.query_string.decode('utf-8', errors='ignore') if request.query_string else ''
    if raw_qs:
        target_url += f"?{raw_qs}"
        
    client_ip = request.headers.get('X-Forwarded-For', request.remote_addr or '127.0.0.1').split(',')[0].strip()
    method = request.method.upper()
    full_uri = f"/{subpath}" + (f"?{raw_qs}" if raw_qs else "")
    user_agent = request.headers.get('User-Agent', '')
    
    # ── Optimasi Latensi: Bypass Aset Statis ──────────────────────────────────
    is_static = bool(re.search(r'\.(css|js|png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot)$', subpath, re.IGNORECASE))
    
    post_body = ''
    if not is_static and method in ['POST', 'PUT', 'PATCH']:
        post_body = request.get_data(as_text=True)[:2000]
        
    # -- Pipeline Inspeksi Keamanan (otomatis bypass jika monitoring_enabled == False) --
    if not is_static and getattr(site, 'monitoring_enabled', True):
        now = datetime.utcnow()
        site.last_ping_at = now
        if site.status == 'Menunggu Konektor':
            site.status = 'Terhubung'
        site.total_requests_received = (site.total_requests_received or 0) + 1

        # Ingest ke Live Traffic Sniffer & Flow Aggregator
        pkg_len = max(len(full_uri) + len(post_body) + 64, 64)
        live_sniffer.ingest_packet(
            src_ip=client_ip,
            dst_ip='127.0.0.1',
            src_port=54321,
            dst_port=5000,
            protocol='TCP',
            length=pkg_len,
            flags='P' if method == 'POST' else 'S',
            window=64240,
            website_id=site.id
        )

        # 1. Layer 1: Deteksi DDoS (Rate Limiter)
        current_rps = ddos_detector.record_request(site.id, client_ip)
        is_ddos, ddos_rate, ddos_conf = ddos_detector.evaluate_ip_rate(
            site.id, client_ip, threshold_req=site.ddos_threshold_req, window_sec=site.ddos_window_sec
        )
        if is_ddos:
            cutoff_ddos = datetime.utcnow() - timedelta(seconds=30)
            recent_ddos = Alert.query.filter(
                Alert.website_id == site.id,
                Alert.attack_type == 'DDoS',
                Alert.source_ip == client_ip,
                Alert.created_at >= cutoff_ddos
            ).first()
            if not recent_ddos:
                alert_obj = Alert(
                    website_id=site.id,
                    attack_type='DDoS',
                    severity='Kritis',
                    status='Diblokir',
                    source_ip=client_ip,
                    target_endpoint=full_uri[:250],
                    payload_sample=f"Gateway HTTP Flood: {ddos_rate} reqs dalam {site.ddos_window_sec}s (RPS: {current_rps:.1f})",
                    pattern_detected=f"HTTP Flood Rate Limit Exceeded ({ddos_rate} reqs)",
                    confidence_score=ddos_conf,
                    detector_source='Gateway L1 - Rate Limiter',
                    notes='Request diblokir secara otomatis oleh NIDS Gateway sebelum mencapai backend.'
                )
                db.session.add(alert_obj)
                site.status = 'Serangan Aktif'
                site.total_alerts_count = (site.total_alerts_count or 0) + 1
                db.session.commit()
                try:
                    TelegramService.send_alert_notification_async(site.owner, site, alert_obj)
                except Exception:
                    pass
            return render_template('gateway_blocked.html', status_code=429, reason="DDoS Traffic Flood Exceeded", ip=client_ip, uri=full_uri, payload=None), 429

        # 2. Layer 2: Deteksi Web Attack (SQLi & XSS via Regex + Text Model)
        is_attack, attack_type, pattern_desc, conf_score, payload_sample = web_attack_detector.inspect_request(
            uri=full_uri, method=method, post_body=post_body
        )
        if is_attack:
            norm_type = 'XSS' if 'XSS' in attack_type else ('SQL Injection' if 'SQL' in attack_type else attack_type)
            sev_val = 'Peringatan' if norm_type == 'XSS' else 'Kritis'
            alert_obj = Alert(
                website_id=site.id,
                attack_type=norm_type,
                severity=sev_val,
                status='Diblokir',
                source_ip=client_ip,
                target_endpoint=full_uri[:250],
                payload_sample=payload_sample[:250],
                pattern_detected=pattern_desc[:200],
                confidence_score=conf_score,
                detector_source='Gateway L2 - Web Attack WAF',
                notes=f'Upaya serangan {norm_type} berhasil diblokir oleh NIDS Gateway.'
            )
            db.session.add(alert_obj)
            db.session.flush()
            site.status = 'Serangan Aktif'
            site.total_alerts_count = (site.total_alerts_count or 0) + 1
            
            # Catat log entry
            log_entry = LogEntry(
                website_id=site.id,
                alert_id=alert_obj.id,
                ip_address=client_ip,
                http_method=method,
                request_uri=full_uri,
                status_code=403,
                user_agent=user_agent[:250],
                is_suspicious=True,
                attack_label=norm_type,
                confidence=conf_score
            )
            db.session.add(log_entry)
            db.session.commit()
            try:
                TelegramService.send_alert_notification_async(site.owner, site, alert_obj)
            except Exception:
                pass
            return render_template('gateway_blocked.html', reason=f"Ancaman {norm_type} Terdeteksi", ip=client_ip, uri=full_uri, payload=payload_sample), 403

    # ── Forwarding Request ke Origin Server (Clean Traffic) ──────────────────
    # Hapus Accept-Encoding browser (br/zstd) dan minta 'identity' agar respons HTML/asset
    # tidak rusak menjadi karakter biner terkompresi (Brotli/Zstd) saat diteruskan & di-rewrite.
    skip_req_headers = HOP_BY_HOP_HEADERS | {
        'host', 'accept-encoding', 'content-length',
        'x-verix-custom-domain', 'x-forwarded-host'
    }
    forward_headers = {k: v for k, v in request.headers if k.lower() not in skip_req_headers}
    forward_headers['Accept-Encoding'] = 'identity'
    forward_headers['X-Forwarded-For'] = client_ip
    forward_headers['X-Forwarded-Proto'] = request.scheme
    forward_headers['X-NIDS-Proxy'] = 'Active-Gateway-v2'

    try:
        req_data = request.get_data() if method in ['POST', 'PUT', 'PATCH'] else None
        backend_resp = gateway_session.request(
            method=method,
            url=target_url,
            headers=forward_headers,
            data=req_data,
            params=None,
            cookies=request.cookies,
            allow_redirects=False,
            timeout=(5.0, 30.0),
            stream=True
        )

        # Catat log normal
        if not is_static:
            log_entry = LogEntry(
                website_id=site.id,
                ip_address=client_ip,
                http_method=method,
                request_uri=full_uri,
                status_code=backend_resp.status_code,
                user_agent=user_agent[:250],
                is_suspicious=False,
                attack_label='BENIGN',
                confidence=0.0
            )
            metric = TrafficMetric(
                website_id=site.id,
                timestamp=datetime.utcnow(),
                request_count=1,
                suspicious_count=0,
                unique_ips=1,
                current_rps=current_rps if 'current_rps' in locals() else 1.0
            )
            db.session.add(log_entry)
            db.session.add(metric)
            db.session.commit()

        excluded_headers = HOP_BY_HOP_HEADERS | {'content-encoding', 'content-length', 'set-cookie'}
        resp_headers = [(k, v) for k, v in backend_resp.headers.items() if k.lower() not in excluded_headers]

        # Ekstrak seluruh header Set-Cookie secara terpisah (mencegah korup koma pada multi-cookie Laravel)
        raw_set_cookies = []
        if hasattr(backend_resp, 'raw') and backend_resp.raw is not None and hasattr(backend_resp.raw, 'headers'):
            raw_hdrs = backend_resp.raw.headers
            if hasattr(raw_hdrs, 'getlist'):
                raw_set_cookies = raw_hdrs.getlist('Set-Cookie')
            elif hasattr(raw_hdrs, 'get_all'):
                raw_set_cookies = raw_hdrs.get_all('Set-Cookie') or []
        if not raw_set_cookies and 'Set-Cookie' in backend_resp.headers:
            raw_set_cookies = [backend_resp.headers['Set-Cookie']]

        # Handle Location header on redirects to keep visitor in gateway or custom domain
        new_resp_headers = []
        for k, v in resp_headers:
            if k.lower() == 'location':
                if custom_domain:
                    if v.startswith(origin_base):
                        v = v.replace(origin_base, public_origin, 1)
                    elif v.startswith(backend_origin):
                        v = v.replace(backend_origin, public_origin, 1)
                else:
                    gw_prefix = f"/gateway/{site.public_id}"
                    if v.startswith(origin_base):
                        v = v.replace(origin_base, gw_prefix, 1)
                    elif v.startswith(backend_origin):
                        v = v.replace(backend_origin, gw_prefix, 1)
                    elif v.startswith('/') and not v.startswith(gw_prefix):
                        v = f"{gw_prefix}{v}"
            new_resp_headers.append((k, v))

        for sc in raw_set_cookies:
            # Hapus atribut Domain origin (mis. .vercel.app) agar cookie session/CSRF menempel di domain aktif
            sc = re.sub(r';\s*Domain=[^;]+', '', sc, flags=re.IGNORECASE)
            if request.scheme == 'http':
                sc = re.sub(r';\s*Secure\b', '', sc, flags=re.IGNORECASE)
            new_resp_headers.append(('Set-Cookie', sc))

        content_type = backend_resp.headers.get('content-type', '').lower()
        if 'text/html' in content_type:
            raw_html = backend_resp.content.decode('utf-8', errors='ignore')
            if custom_domain:
                # Mode Full Custom Domain: ganti URL origin absolut ke domain publik, biarkan path / tetap bersih
                rewritten_html = raw_html.replace(origin_base, public_origin)
                if backend_origin != origin_base:
                    rewritten_html = rewritten_html.replace(backend_origin, public_origin)
            else:
                # Mode URL Gateway: pastikan link internal, asset, dan form action tetap di route /gateway/<token>/
                gw_prefix = f"/gateway/{site.public_id}"
                rewritten_html = raw_html.replace(origin_base, gw_prefix)
                if backend_origin != origin_base:
                    rewritten_html = rewritten_html.replace(backend_origin, gw_prefix)
                rewritten_html = re.sub(
                    r'(href|action|src)=(["\'])/(?!gateway/|https?://|//)',
                    rf'\1=\2{gw_prefix}/',
                    rewritten_html
                )
            return Response(rewritten_html, status=backend_resp.status_code, headers=new_resp_headers)

        response = Response(
            stream_with_context(backend_resp.iter_content(chunk_size=4096)),
            status=backend_resp.status_code,
            headers=new_resp_headers
        )
        return response

    except requests.exceptions.RequestException as e:
        return jsonify({
            'error': 'Bad Gateway',
            'message': f"Origin Server ({origin_base}) tidak dapat dijangkau oleh NIDS Gateway.",
            'details': str(e)
        }), 502


# ── Routes: AI Assistant ──────────────────────────────────────────────────────
@app.route('/assistant/<site_id:website_id>', methods=['GET', 'POST'])
@login_required
def assistant(website_id):
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    if request.method == 'POST':
        # Delegate to api_ai_chat logic
        return api_ai_chat()

    alert_id = request.args.get('alert_id', type=int)
    target_alert = None
    if alert_id:
        target_alert = Alert.query.filter_by(id=alert_id, website_id=website_id).first()

    # Load all saved history messages for this website & user
    all_history = ChatMessage.query.filter_by(website_id=website_id, user_id=current_user.id)\
                                   .order_by(ChatMessage.created_at.asc()).all()

    # If user explicitly requested to restore old chats in the active window (?load_history=1)
    load_history = request.args.get('load_history', '0') == '1'
    chat_history = all_history if load_history else []

    return render_template(
        'dashboard/assistant.html',
        site=site,
        history=chat_history,
        all_saved_history=all_history,
        target_alert=target_alert,
        load_history=load_history
    )


@app.route('/api/ai/history/clear/<site_id:website_id>', methods=['POST'])
@login_required
def api_clear_ai_history(website_id):
    Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    ChatMessage.query.filter_by(website_id=website_id, user_id=current_user.id).delete()
    db.session.commit()
    return jsonify({'success': True, 'message': 'Riwayat percakapan berhasil dibersihkan.'})


@app.route('/api/ai/history/sessions/<site_id:website_id>', methods=['GET'])
@login_required
def api_ai_history_sessions(website_id):
    """Return grouped sessions (title + meta) for the history sidebar list."""
    Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    from sqlalchemy import func
    rows = db.session.query(
        ChatMessage.session_id,
        ChatMessage.session_title,
        func.count(ChatMessage.id).label('msg_count'),
        func.min(ChatMessage.created_at).label('started_at'),
        func.max(ChatMessage.created_at).label('last_at')
    ).filter_by(
        website_id=website_id, user_id=current_user.id
    ).group_by(ChatMessage.session_id, ChatMessage.session_title)\
     .order_by(func.max(ChatMessage.created_at).desc()).all()

    sessions = []
    for r in rows:
        sessions.append({
            'session_id': r.session_id or '',
            'title': r.session_title or 'Percakapan',
            'msg_count': r.msg_count,
            'started_at': r.started_at.strftime('%d %b %Y, %H:%M') if r.started_at else '-',
            'last_at': r.last_at.strftime('%d %b %Y, %H:%M') if r.last_at else '-',
        })
    return jsonify({'success': True, 'sessions': sessions, 'total': len(sessions)})


@app.route('/api/ai/history/session/<site_id:website_id>/<string:session_id>', methods=['GET', 'DELETE'])
@login_required
def api_ai_session_handler(website_id, session_id):
    """Retrieve all messages or delete an entire session."""
    Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    if request.method == 'DELETE':
        ChatMessage.query.filter_by(
            website_id=website_id, user_id=current_user.id, session_id=session_id
        ).delete()
        db.session.commit()
        return jsonify({'success': True, 'message': 'Sesi berhasil dihapus.'})

    # GET: return all messages belonging to this session
    messages = ChatMessage.query.filter_by(
        website_id=website_id, user_id=current_user.id, session_id=session_id
    ).order_by(ChatMessage.created_at.asc()).all()

    first_title = messages[0].session_title if messages and messages[0].session_title else 'Percakapan'
    return jsonify({
        'success': True,
        'session_id': session_id,
        'title': first_title,
        'messages': [{
            'id': m.id,
            'role': m.role,
            'content': m.content,
            'created_at': m.created_at.strftime('%d/%m/%Y %H:%M:%S') if m.created_at else ''
        } for m in messages]
    })


@app.route('/api/ai/chat', methods=['POST'])
@login_required
def api_ai_chat():
    from services.assistant_service import SecurityAssistantService
    user_api_key = request.headers.get('X-User-Api-Key', '').strip()
    data = request.get_json(silent=True) or {}
    message = (data.get('message') or data.get('question') or '').strip()
    if not message:
        return jsonify({'success': False, 'reply': 'Pesan pertanyaan tidak boleh kosong.'}), 400

    model = data.get('model', 'gemini-3.5-flash-lite').strip()
    website_id = None
    try:
        if data.get('website_id') is not None:
            website_id = int(data.get('website_id'))
    except (ValueError, TypeError):
        pass

    alert_id = None
    try:
        if data.get('alert_id') is not None:
            alert_id = int(data.get('alert_id'))
    except (ValueError, TypeError):
        pass

    attack_log = data.get('attack_log')
    client_history = data.get('history') or []
    client_session_id = (data.get('session_id') or '').strip()

    # Verifikasi kepemilikan website_id & alert_id (cegah lintas-tenant IDOR)
    is_sa = getattr(current_user, 'is_superadmin', False)
    if website_id is not None:
        site_check = Website.query.get(website_id) if is_sa else Website.query.filter_by(id=website_id, user_id=current_user.id).first()
        if not site_check:
            return jsonify({'success': False, 'reply': 'Akses ditolak: website tidak ditemukan atau bukan milik Anda.'}), 403

    # If attack_log not supplied but alert_id is, load from DB (dengan cek kepemilikan)
    if alert_id is not None:
        if is_sa:
            a = Alert.query.get(alert_id)
        else:
            a = Alert.query.join(Website, Alert.website_id == Website.id)\
                           .filter(Alert.id == alert_id, Website.user_id == current_user.id).first()
        if not a:
            return jsonify({'success': False, 'reply': 'Akses ditolak: alert tidak ditemukan atau bukan milik Anda.'}), 403
        if not attack_log:
            attack_log = {
                'attack_type': a.attack_type,
                'severity': a.severity,
                'target_endpoint': a.target_endpoint or '/',
                'pattern_detected': a.pattern_detected or a.attack_type,
                'payload_sample': a.payload_sample or '',
                'source_ip': a.source_ip or '-',
                'created_at': a.created_at.strftime('%Y-%m-%d %H:%M:%S') if a.created_at else '-'
            }

    # Enforce daily LLM quota when using shared Server Key (non-BYOK & non-superadmin)
    if not user_api_key and not getattr(current_user, 'is_superadmin', False):
        if not current_user.can_ask_llm():
            limit_val = current_user.llm_daily_limit or 50
            return jsonify({
                'success': False,
                'reply': f'Batas kuota harian AI Copilot ({limit_val} pertanyaan/hari untuk Server Key) telah tercapai. Masukkan API Key pribadi pada menu API Key (BYOK) atau hubungi Superadmin.'
            }), 429

    # Use client active session history if provided (even empty list [])
    # This ensures that starting a new session on refresh starts with a clean context
    history_to_use = client_history if (client_history is not None) else []

    result = SecurityAssistantService.generate_copilot_response(
        prompt=message,
        model=model,
        user_api_key=user_api_key,
        attack_log=attack_log,
        history=history_to_use
    )

    if result.get('success') and not user_api_key and result.get('provider') == 'google-ai-studio':
        try:
            current_user.record_llm_question()
        except Exception:
            db.session.rollback()

    # Persist conversation to DB if website_id provided
    if website_id:
        try:
            import uuid as _uuid
            # Generate or reuse session_id
            sess_id = client_session_id if client_session_id else str(_uuid.uuid4())
            # Auto-generate session title from first user message (truncate to 60 chars)
            raw_title = message[:60].strip()
            if len(message) > 60:
                raw_title += '...'
            # Check if session already has a title stored
            existing = ChatMessage.query.filter_by(
                website_id=website_id, user_id=current_user.id, session_id=sess_id
            ).first()
            sess_title = existing.session_title if existing and existing.session_title else raw_title

            msg1 = ChatMessage(user_id=current_user.id, website_id=website_id, alert_id=alert_id,
                               role='user', content=message,
                               session_id=sess_id, session_title=sess_title)
            msg2 = ChatMessage(user_id=current_user.id, website_id=website_id, alert_id=alert_id,
                               role='assistant', content=result.get('reply', ''),
                               session_id=sess_id, session_title=sess_title)
            db.session.add(msg1)
            db.session.add(msg2)
            db.session.commit()
            result['session_id'] = sess_id
            result['session_title'] = sess_title
        except Exception:
            db.session.rollback()

    return jsonify(result)


# ── Routes: Mitigation Guide ──────────────────────────────────────────────────
@app.route('/mitigation/<int:alert_id>')
@login_required
def mitigation(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    site  = Website.query.filter_by(id=alert.website_id, user_id=current_user.id).first_or_404()
    guide = get_mitigation(alert.attack_type, alert.source_ip)
    return render_template('dashboard/mitigation.html', alert=alert, site=site, guide=guide)


# ── Routes: Upload & Analisis CSV CICIDS2017 ──────────────────────────────────
@app.route('/api/model-status')
@login_required
def api_model_status():
    """Cek apakah model CICIDS2017 (.pkl) sudah dimuat atau menggunakan fallback heuristik."""
    from detectors.cicids_flow_detector import flow_detector
    return jsonify({
        'xgb_loaded': flow_detector.xgb_model is not None,
        'scaler_loaded': flow_detector.scaler is not None,
        'algorithm': flow_detector.algorithm,
    })



@app.route('/analyze/<site_id:website_id>/sample-csv')
@login_required
def download_sample_csv(website_id):
    """Download lightweight CICIDS2017 sample CSV (300 mixed rows, no Label column) for instant testing."""
    Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    sample_path = os.path.join(app.root_path, 'data', 'sample_cicids2017_test.csv')
    if not os.path.exists(sample_path):
        flash('File contoh CSV CICIDS2017 tidak ditemukan di server.', 'warning')
        return redirect(url_for('analyze_csv', website_id=website_id))
    return send_file(
        sample_path,
        mimetype='text/csv',
        as_attachment=True,
        download_name='Sample_CICIDS2017_Verix.csv'
    )


@app.route('/analyze/<site_id:website_id>/sample-ciciot2023-csv')
@login_required
def download_sample_ciciot2023_csv(website_id):
    """Download lightweight CIC-IoT-2023 sample CSV (300 mixed unseen rows, no Label column) for instant testing."""
    Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    sample_path = os.path.join(app.root_path, 'data', 'sample_ciciot2023_test.csv')
    if not os.path.exists(sample_path):
        flash('File contoh CSV CIC-IoT-2023 tidak ditemukan di server.', 'warning')
        return redirect(url_for('analyze_csv', website_id=website_id))
    return send_file(
        sample_path,
        mimetype='text/csv',
        as_attachment=True,
        download_name='Sample_CIC_IoT_2023_Verix.csv'
    )


@app.route('/analyze/<site_id:website_id>', methods=['GET', 'POST'])
@login_required
def analyze_csv(website_id):
    """
    Upload file CSV CICIDS2017 (atau log CSV custom) dan jalankan analisis
    batch menggunakan Model Tabel Kustom atau XGBoost CICIDS2017 Flow Detector.
    Menampilkan laporan hasil forensik lengkap langsung di halaman Analisis CSV.
    """
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    analysis_result = None

    if request.method == 'POST':
        import csv
        import io
        import time

        t_start = time.perf_counter()
        file = request.files.get('csv_file')
        if not file or not file.filename:
            flash('Pilih file CSV terlebih dahulu.', 'warning')
            return redirect(url_for('analyze_csv', website_id=website_id))

        if not file.filename.lower().endswith('.csv'):
            flash('Hanya file berformat .csv yang didukung.', 'danger')
            return redirect(url_for('analyze_csv', website_id=website_id))

        save_to_dashboard = '1' in request.form.getlist('save_alerts')

        # Baca file CSV
        try:
            raw_bytes = file.read()
            file_size_kb = round(len(raw_bytes) / 1024.0, 1)
            if not raw_bytes:
                flash('File CSV kosong.', 'danger')
                return redirect(url_for('analyze_csv', website_id=website_id))
            content = raw_bytes.decode('utf-8-sig', errors='replace')
        except Exception as e:
            app.logger.warning(f'CSV read error: {e}')
            flash('Gagal membaca file CSV. Pastikan file tidak rusak dan berformat UTF-8.', 'danger')
            return redirect(url_for('analyze_csv', website_id=website_id))

        max_rows = 5000  # batas maks baris yang diproses per upload
        max_alerts = 100  # batasi alert tersimpan agar DB tetap ringan & cepat

        # -- 1. Coba cocokkan dengan Model Tabel Kustom yang dilatih Superadmin --
        tab_match = None
        df_up = None
        try:
            from detectors.custom_tabular_detector import custom_tabular_detector
            from services.dataset_trainer import _read_csv_flexible
            if custom_tabular_detector.get_model_info().get('loaded'):
                df_up = _read_csv_flexible(io.BytesIO(raw_bytes), nrows=max_rows)
                tab_match = custom_tabular_detector.match_and_predict_df(df_up)
        except Exception as e:
            app.logger.warning(f'Custom tabular analysis skipped: {e}')
            tab_match = None

        if tab_match and df_up is not None:
            preds = tab_match['predictions']
            schema_name = tab_match['schema_name']
            total = len(preds)
            attack_count = 0
            alerts_created = 0
            label_counts = {}
            label_is_attack = {}
            sample_attacks = []
            sample_benign = []
            first_alert = None

            ip_col = None
            for cand in ('Source IP', 'Src IP', 'src_ip', 'source_ip', 'ip'):
                if cand in df_up.columns:
                    ip_col = cand
                    break

            for i, p in enumerate(preds, start=1):
                lbl = str(p['label'])
                is_atk = bool(p['is_attack'])
                conf = round(float(p['confidence']), 1)
                label_counts[lbl] = label_counts.get(lbl, 0) + 1
                label_is_attack[lbl] = is_atk
                src_ip = str(df_up.iloc[i - 1][ip_col]) if ip_col else 'CSV Upload'
                severity = 'Kritis' if conf >= 80 else ('Tinggi' if conf >= 60 else 'Peringatan')

                if is_atk:
                    attack_count += 1
                    if len(sample_attacks) < 25:
                        sample_attacks.append({
                            'row_num': i,
                            'source_ip': src_ip[:50],
                            'target': f'CSV Row #{i}',
                            'label': lbl,
                            'confidence': conf,
                            'is_attack': True,
                            'severity': severity
                        })
                    if save_to_dashboard and alerts_created < max_alerts:
                        alert_obj = Alert(
                            website_id=site.id,
                            attack_type=lbl[:80],
                            severity=severity,
                            status='Terdeteksi',
                            source_ip=src_ip[:50],
                            target_endpoint=f'CSV Row #{i}'[:250],
                            payload_sample=f'{file.filename} baris #{i}: Prediksi={lbl}'[:500],
                            pattern_detected=f'Tabel Kustom ML ({tab_match["feature_count"]} fitur): {lbl} ({conf:.1f}%)'[:200],
                            confidence_score=conf,
                            detector_source=f'Custom Tabular XGBoost ({schema_name})'[:80],
                            notes='Terdeteksi dari upload CSV menggunakan Model Tabel Kustom yang dilatih Superadmin.'
                        )
                        db.session.add(alert_obj)
                        alerts_created += 1
                        if first_alert is None or (severity == 'Kritis' and first_alert.severity != 'Kritis'):
                            first_alert = alert_obj
                elif len(sample_benign) < 8:
                    sample_benign.append({
                        'row_num': i,
                        'source_ip': src_ip[:50],
                        'target': f'CSV Row #{i}',
                        'label': lbl,
                        'confidence': conf,
                        'is_attack': False,
                        'severity': 'Normal'
                    })

            if save_to_dashboard and alerts_created > 0:
                db.session.commit()
                site.total_alerts_count = (site.total_alerts_count or 0) + alerts_created
                if attack_count > 0:
                    site.status = 'Serangan Aktif'
                db.session.commit()
                if first_alert is not None:
                    try:
                        TelegramService.send_alert_notification_async(site.owner, site, first_alert)
                    except Exception as e:
                        app.logger.warning(f'Telegram CSV alert failed: {e}')

            duration_ms = round((time.perf_counter() - t_start) * 1000, 1)
            benign_count = total - attack_count
            distribution = [
                {
                    'label': k,
                    'count': v,
                    'pct': round((v / total) * 100, 1) if total else 0.0,
                    'is_attack': label_is_attack.get(k, True)
                }
                for k, v in sorted(label_counts.items(), key=lambda x: x[1], reverse=True)
            ]
            analysis_result = {
                'filename': file.filename,
                'file_size_kb': file_size_kb,
                'model_name': f'Custom Tabular XGBoost ({schema_name})',
                'model_type': 'custom',
                'duration_ms': duration_ms,
                'total_rows_in_file': total,
                'rows_analyzed': total,
                'was_sampled': False,
                'benign_count': benign_count,
                'attack_count': attack_count,
                'attack_rate_pct': round((attack_count / total) * 100, 1) if total else 0.0,
                'alerts_created': alerts_created,
                'saved_to_dashboard': save_to_dashboard,
                'distribution': distribution,
                'sample_rows': (sample_attacks + sample_benign)[:30]
            }
            return render_template('dashboard/analyze.html', site=site, analysis_result=analysis_result)

        # -- 2. Model Network Flow CICIDS2017 (Streaming + Even-Stride Sampling + Vectorized Batch) --
        lines = content.splitlines()
        if len(lines) < 2:
            flash('File CSV kosong atau tidak memiliki baris data.', 'danger')
            return redirect(url_for('analyze_csv', website_id=website_id))

        header_line = lines[0]
        # Auto-detect delimiter (comma vs semicolon)
        delim = ';' if header_line.count(';') > header_line.count(',') else ','
        data_lines = [ln for ln in lines[1:] if ln.strip()]
        total_rows_in_file = len(data_lines)
        if total_rows_in_file == 0:
            flash('File CSV hanya berisi header tanpa baris data.', 'danger')
            return redirect(url_for('analyze_csv', website_id=website_id))

        # Jika file besar (> 5000 baris), ambil sampel merata sepanjang file
        # (agar serangan di bagian tengah/akhir seperti Friday-DDos tetap tertangkap!)
        was_sampled = False
        if total_rows_in_file > max_rows:
            was_sampled = True
            step = total_rows_in_file / max_rows
            selected_indices = [int(i * step) for i in range(max_rows)]
            sampled_lines = [data_lines[idx] for idx in selected_indices]
            sampled_row_nums = [idx + 1 for idx in selected_indices]
        else:
            sampled_lines = data_lines
            sampled_row_nums = list(range(1, total_rows_in_file + 1))

        sampled_csv_text = header_line + '\n' + '\n'.join(sampled_lines)
        reader = csv.DictReader(io.StringIO(sampled_csv_text), delimiter=delim)
        if not reader.fieldnames:
            flash('Header CSV tidak valid.', 'danger')
            return redirect(url_for('analyze_csv', website_id=website_id))

        clean_headers = [h.strip() for h in reader.fieldnames if h is not None]

        # -- 2A. Auto-Route: Cek apakah CSV sesuai skema CIC-IoT-2023 (Parallel Modern Model) --
        from detectors.ciciot2023_detector import ciciot2023_detector
        is_ciciot_match, ciciot_hits, ciciot_total = ciciot2023_detector.matches_headers(clean_headers)

        if is_ciciot_match and ciciot2023_detector.get_model_info().get('loaded'):
            parsed_rows = []
            for raw_row in reader:
                clean_row = {
                    k.strip(): (v.strip() if isinstance(v, str) else '')
                    for k, v in raw_row.items() if k is not None
                }
                parsed_rows.append(clean_row)

            if not parsed_rows:
                flash('Tidak ada baris valid yang dapat dibaca dari file CSV CIC-IoT-2023.', 'warning')
                return redirect(url_for('analyze_csv', website_id=website_id))

            batch_results = ciciot2023_detector.predict_batch(parsed_rows)

            total = len(batch_results)
            attack_count = 0
            alerts_created = 0
            label_counts = {}
            label_is_attack = {}
            sample_attacks = []
            sample_benign = []

            for idx, (row, result) in enumerate(zip(parsed_rows, batch_results)):
                row_num = sampled_row_nums[idx] if idx < len(sampled_row_nums) else (idx + 1)
                label = str(result.get('primary_label', 'Benign'))
                conf = round(float(result.get('confidence', 0.0)), 1)
                is_atk = bool(result.get('is_attack', False))

                label_counts[label] = label_counts.get(label, 0) + 1
                label_is_attack[label] = is_atk

                src_ip = row.get('Source IP') or row.get('Src IP') or row.get('source_ip') or f'CIC-IoT23 #{row_num}'
                proto_tag = 'HTTPS' if row.get('HTTPS') in ('1', '1.0', 'True') else (
                    'HTTP' if row.get('HTTP') in ('1', '1.0', 'True') else (
                        'DNS' if row.get('DNS') in ('1', '1.0', 'True') else (
                            'TCP' if row.get('TCP') in ('1', '1.0', 'True') else (
                                'UDP' if row.get('UDP') in ('1', '1.0', 'True') else 'Flow'
                            )
                        )
                    )
                )

                if is_atk:
                    attack_count += 1
                    lbl_low = label.lower()
                    if 'ddos' in lbl_low or 'dos' in lbl_low or 'mirai' in lbl_low:
                        attack_type = 'DDoS' if 'ddos' in lbl_low else ('Mirai Botnet' if 'mirai' in lbl_low else 'DoS')
                        severity = 'Kritis'
                    elif 'web' in lbl_low or 'sql' in lbl_low or 'xss' in lbl_low:
                        attack_type = 'Web Attack (CIC-IoT-2023)'
                        severity = 'Kritis'
                    elif 'recon' in lbl_low or 'scan' in lbl_low:
                        attack_type = 'PortScan'
                        severity = 'Tinggi'
                    elif 'brute' in lbl_low:
                        attack_type = 'Brute Force'
                        severity = 'Tinggi'
                    elif 'spoof' in lbl_low:
                        attack_type = 'Spoofing'
                        severity = 'Tinggi'
                    else:
                        attack_type = label[:80]
                        severity = 'Peringatan'

                    if len(sample_attacks) < 25:
                        sample_attacks.append({
                            'row_num': row_num,
                            'source_ip': src_ip[:50],
                            'target': f'{proto_tag} Flow',
                            'label': label,
                            'confidence': conf,
                            'is_attack': True,
                            'severity': severity
                        })

                    if save_to_dashboard and alerts_created < max_alerts:
                        alert_obj = Alert(
                            website_id=site.id,
                            attack_type=attack_type,
                            severity=severity,
                            status='Terdeteksi',
                            source_ip=src_ip[:50],
                            target_endpoint=f'{proto_tag} Flow (Row #{row_num})'[:250],
                            payload_sample=f'{file.filename} baris #{row_num}: Label={label}'[:500],
                            pattern_detected=f'CIC-IoT-2023 ML: {label} (confidence: {conf:.1f}%)'[:200],
                            confidence_score=conf,
                            detector_source='CIC-IoT-2023 Flow XGBoost',
                            notes='Terdeteksi dari analisis forensik upload CSV menggunakan model paralel CIC-IoT-2023.'
                        )
                        db.session.add(alert_obj)
                        alerts_created += 1
                elif len(sample_benign) < 8:
                    sample_benign.append({
                        'row_num': row_num,
                        'source_ip': src_ip[:50],
                        'target': f'{proto_tag} Flow',
                        'label': label,
                        'confidence': conf,
                        'is_attack': False,
                        'severity': 'Normal'
                    })

            if save_to_dashboard and alerts_created > 0:
                db.session.commit()
                site.total_alerts_count = (site.total_alerts_count or 0) + alerts_created
                if attack_count > 0:
                    site.status = 'Serangan Aktif'
                db.session.commit()

            duration_ms = round((time.perf_counter() - t_start) * 1000, 1)
            benign_count = total - attack_count
            distribution = [
                {
                    'label': k,
                    'count': v,
                    'pct': round((v / total) * 100, 1) if total else 0.0,
                    'is_attack': label_is_attack.get(k, True)
                }
                for k, v in sorted(label_counts.items(), key=lambda x: x[1], reverse=True)
            ]

            analysis_result = {
                'filename': file.filename,
                'file_size_kb': file_size_kb,
                'model_name': f'XGBoost CIC-IoT-2023 ({ciciot_hits}/{ciciot_total} fitur cocok)',
                'model_type': 'ciciot2023',
                'duration_ms': duration_ms,
                'total_rows_in_file': total_rows_in_file,
                'rows_analyzed': total,
                'was_sampled': was_sampled,
                'benign_count': benign_count,
                'attack_count': attack_count,
                'attack_rate_pct': round((attack_count / total) * 100, 1) if total else 0.0,
                'alerts_created': alerts_created,
                'saved_to_dashboard': save_to_dashboard,
                'distribution': distribution,
                'sample_rows': (sample_attacks + sample_benign)[:30]
            }
            return render_template('dashboard/analyze.html', site=site, analysis_result=analysis_result)

        # -- 2B. Auto-Route: Skema CICIDS2017 (Model Flow Klasik tetap dipertahankan) --
        from detectors.cicids_flow_detector import flow_detector
        expected_feats = list(flow_detector.features or [])
        matched_feats = [f for f in expected_feats if f in clean_headers]

        if len(matched_feats) < 3:
            flash(
                f'Kolom CSV tidak cocok dengan format CIC-IoT-2023, CICIDS2017, maupun Model Tabel Kustom. '
                f'Gunakan dataset CIC-IoT-2023 / CICIDS2017 atau klik tombol "Unduh Contoh CSV" di atas.',
                'warning'
            )
            return redirect(url_for('analyze_csv', website_id=website_id))

        parsed_rows = []
        for raw_row in reader:
            clean_row = {
                k.strip(): (v.strip() if isinstance(v, str) else '')
                for k, v in raw_row.items() if k is not None
            }
            parsed_rows.append(clean_row)

        if not parsed_rows:
            flash('Tidak ada baris valid yang dapat dibaca dari file CSV.', 'warning')
            return redirect(url_for('analyze_csv', website_id=website_id))

        # Vectorized XGBoost batch inference (~100ms untuk ribuan baris!)
        batch_results = flow_detector.predict_batch(parsed_rows, exclude_dest_port=True)

        total = len(batch_results)
        attack_count = 0
        alerts_created = 0
        label_counts = {}
        label_is_attack = {}
        sample_attacks = []
        sample_benign = []

        for idx, (row, result) in enumerate(zip(parsed_rows, batch_results)):
            row_num = sampled_row_nums[idx] if idx < len(sampled_row_nums) else (idx + 1)
            label = str(result.get('primary_label', 'BENIGN'))
            conf = round(float(result.get('confidence', 0.0)), 1)
            is_atk = bool(result.get('is_attack', False))

            label_counts[label] = label_counts.get(label, 0) + 1
            label_is_attack[label] = is_atk

            src_ip = row.get('Source IP') or row.get('Src IP') or row.get('source_ip') or f'CSV Flow #{row_num}'
            dst_port = row.get('Destination Port') or row.get('Dst Port') or '0'

            if is_atk:
                attack_count += 1
                if 'DDoS' in label or 'DoS' in label or 'Bot' in label:
                    attack_type = 'DDoS'
                    severity = 'Kritis'
                elif 'SQL' in label:
                    attack_type = 'SQL Injection'
                    severity = 'Kritis'
                elif 'XSS' in label:
                    attack_type = 'XSS'
                    severity = 'Peringatan'
                elif 'PortScan' in label:
                    attack_type = 'PortScan'
                    severity = 'Tinggi'
                elif 'Brute' in label or 'Patator' in label:
                    attack_type = 'Brute Force'
                    severity = 'Tinggi'
                else:
                    attack_type = label[:80]
                    severity = 'Peringatan'

                if len(sample_attacks) < 25:
                    sample_attacks.append({
                        'row_num': row_num,
                        'source_ip': src_ip[:50],
                        'target': f'Port {dst_port}',
                        'label': label,
                        'confidence': conf,
                        'is_attack': True,
                        'severity': severity
                    })

                if save_to_dashboard and alerts_created < max_alerts:
                    alert_obj = Alert(
                        website_id=site.id,
                        attack_type=attack_type,
                        severity=severity,
                        status='Terdeteksi',
                        source_ip=src_ip[:50],
                        target_endpoint=f'Port {dst_port}'[:250],
                        payload_sample=f'{file.filename} baris #{row_num}: Label={label}'[:500],
                        pattern_detected=f'CICIDS2017 ML: {label} (confidence: {conf:.1f}%)'[:200],
                        confidence_score=conf,
                        detector_source='CICIDS Flow XGBoost',
                        notes='Terdeteksi dari analisis forensik upload CSV CICIDS2017.'
                    )
                    db.session.add(alert_obj)
                    alerts_created += 1
            elif len(sample_benign) < 8:
                sample_benign.append({
                    'row_num': row_num,
                    'source_ip': src_ip[:50],
                    'target': f'Port {dst_port}',
                    'label': label,
                    'confidence': conf,
                    'is_attack': False,
                    'severity': 'Normal'
                })

        if save_to_dashboard and alerts_created > 0:
            db.session.commit()
            site.total_alerts_count = (site.total_alerts_count or 0) + alerts_created
            if attack_count > 0:
                site.status = 'Serangan Aktif'
            db.session.commit()

        duration_ms = round((time.perf_counter() - t_start) * 1000, 1)
        benign_count = total - attack_count
        distribution = [
            {
                'label': k,
                'count': v,
                'pct': round((v / total) * 100, 1) if total else 0.0,
                'is_attack': label_is_attack.get(k, True)
            }
            for k, v in sorted(label_counts.items(), key=lambda x: x[1], reverse=True)
        ]

        analysis_result = {
            'filename': file.filename,
            'file_size_kb': file_size_kb,
            'model_name': f'XGBoost CICIDS2017 ({len(matched_feats)}/{len(expected_feats)} fitur cocok)',
            'model_type': 'cicids',
            'duration_ms': duration_ms,
            'total_rows_in_file': total_rows_in_file,
            'rows_analyzed': total,
            'was_sampled': was_sampled,
            'benign_count': benign_count,
            'attack_count': attack_count,
            'attack_rate_pct': round((attack_count / total) * 100, 1) if total else 0.0,
            'alerts_created': alerts_created,
            'saved_to_dashboard': save_to_dashboard,
            'distribution': distribution,
            'sample_rows': (sample_attacks + sample_benign)[:30]
        }

    return render_template('dashboard/analyze.html', site=site, analysis_result=analysis_result)


# ── Routes: Live Sniffer API ──────────────────────────────────────────────────
@app.route('/api/sniffer/status', methods=['GET'])
@login_required
def api_sniffer_status():
    """Mengembalikan status dan telemetri live packet sniffer & flow engine."""
    return jsonify(live_sniffer.stats)


@app.route('/api/sniffer/simulate', methods=['POST'])
@login_required
def api_sniffer_simulate():
    """Menembakkan burst paket serangan live ke sniffer untuk pengujian/demo."""
    data = request.get_json(silent=True) or {}
    attack_type = data.get('attack_type', 'DDoS')
    src_ip = data.get('src_ip', '192.168.1.185')
    count = int(data.get('count', 150))
    website_id = data.get('website_id')
    if website_id:
        if not getattr(current_user, 'is_superadmin', False):
            site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
            website_id = site.id
    else:
        active_site = Website.query.filter_by(user_id=current_user.id).order_by(Website.id.desc()).first()
        website_id = active_site.id if active_site else None
    live_sniffer.simulate_attack_burst(attack_type=attack_type, src_ip=src_ip, packet_count=count, website_id=website_id)
    return jsonify({
        'success': True,
        'message': f'Burst paket {attack_type} ({count} pkt) berhasil ditembakkan ke Live Sniffer target #{website_id} & dianalisis XGBoost!',
        'website_id': website_id
    })


@app.route('/api/sniffer/toggle', methods=['POST'])
@superadmin_required
def api_sniffer_toggle():
    """Menghidupkan atau mematikan thread live packet sniffer secara dinamis (khusus Superadmin)."""
    if live_sniffer.is_running:
        success, msg = live_sniffer.stop()
        action_name = 'STOP_LIVE_SNIFFER'
    else:
        success, msg = live_sniffer.start(mode='Gateway Ingestion & Simulation')
        action_name = 'START_LIVE_SNIFFER'
    log_admin_action(
        action_name,
        target_type='LiveSniffer',
        target_id='global',
        details=msg
    )
    return jsonify({
        'success': success,
        'message': msg,
        'status': live_sniffer.stats['status'],
        'is_running': live_sniffer.is_running
    })


@app.route('/api/websites/<site_id:website_id>/toggle-monitoring', methods=['POST'])
@login_required
def api_toggle_website_monitoring(website_id):
    """Mengaktifkan (LIVE / ON) atau menonaktifkan (OFF / Bypass) pemantauan & alert per website."""
    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    if getattr(site, 'is_suspended', False):
        return jsonify({
            'success': False,
            'message': 'Website ini sedang ditangguhkan oleh Superadmin.'
        }), 403

    data = request.get_json(silent=True) or {}
    if 'enabled' in data:
        new_state = bool(data.get('enabled'))
    else:
        new_state = not bool(getattr(site, 'monitoring_enabled', True))

    site.monitoring_enabled = new_state
    if not new_state:
        site.status = 'Nonaktif'
        live_sniffer.clear_temp_bans(site.id)
    elif site.status == 'Nonaktif':
        site.status = 'Terhubung' if site.is_protection_configured else 'Menunggu Konektor'
    db.session.commit()
    _invalidate_site_cache(site.api_key)

    lang = session.get('lang', 'id')
    if new_state:
        msg = (
            f'Monitoring LIVE aktif untuk {site.name}. Deteksi & alert serangan berjalan.'
            if lang != 'en'
            else f'LIVE monitoring enabled for {site.name}. Attack detection & alerts are active.'
        )
    else:
        msg = (
            f'Monitoring dinonaktifkan (OFF) untuk {site.name}. Trafik lolos normal tanpa alert baru.'
            if lang != 'en'
            else f'Monitoring paused (OFF) for {site.name}. Traffic bypasses safely with no new alerts.'
        )

    return jsonify({
        'success': True,
        'monitoring_enabled': site.monitoring_enabled,
        'status': site.status,
        'message': msg
    })


@app.route('/api/alerts/<int:alert_id>/status', methods=['POST'])
@login_required
def api_update_alert_status(alert_id):
    """Memperbarui status alert (Ditangani, False Positive, Perlu tindakan) oleh analis SOC."""
    alert = Alert.query.get_or_404(alert_id)
    # Verifikasi kepemilikan website
    site = Website.query.filter_by(id=alert.website_id, user_id=current_user.id).first()
    if not site:
        return jsonify({'error': 'Akses ditolak'}), 403

    data = request.get_json(silent=True) or {}
    new_status = data.get('status')
    notes = data.get('notes', '')
    allowed = ['Ditangani', 'False Positive', 'Terdeteksi', 'Perlu tindakan']
    if new_status in allowed:
        alert.status = new_status
        if notes:
            now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M')
            alert.notes = f"{alert.notes or ''}\n[{now_str}] {notes}".strip()
        db.session.commit()
        return jsonify({
            'success': True,
            'message': f'Status alert #{alert_id} berhasil diubah menjadi {new_status}',
            'status': alert.status
        })
    return jsonify({'error': 'Status tidak valid'}), 400


def _safe_csv_cell(val):
    """Bersihkan nilai sel CSV: hapus newline agar baris Excel rapi & cegah CSV Formula Injection."""
    text = '' if val is None else str(val)
    text = text.replace('\r\n', ' ').replace('\r', ' ').replace('\n', ' ').replace('\t', ' ')
    text = text.replace('\u2014', '-').replace('\u2013', '-')
    text = re.sub(r'\s+', ' ', text).strip()
    if text and text[0] in ('=', '+', '-', '@'):
        # Jangan awali tanda kutip untuk angka negatif murni, hanya ekspresi/payload berisiko
        if not re.match(r'^-\d+(\.\d+)?$', text):
            text = "'" + text
    return text


@app.route('/dashboard/<site_id:website_id>/export', methods=['GET'])
@login_required
def export_alerts_csv(website_id):
    """Mengunduh laporan riwayat insiden keamanan dalam format Excel (.xlsx) rapi & berwarna (atau ?format=csv)."""
    import csv
    from io import StringIO
    from services.excel_export import build_alerts_xlsx

    site = Website.query.filter_by(id=website_id, user_id=current_user.id).first_or_404()
    q = Alert.query.filter_by(website_id=site.id)

    # Dukung filter opsional (?type=... & ?severity=... & ?scope=ddos|web & ?format=xlsx|csv)
    f_type = (request.args.get('type') or '').strip()
    f_sev = (request.args.get('severity') or '').strip()
    f_scope = (request.args.get('scope') or '').strip().lower()
    f_format = (request.args.get('format') or 'xlsx').strip().lower()
    if f_type:
        q = q.filter(Alert.attack_type == f_type)
    if f_sev:
        q = q.filter(Alert.severity == f_sev)

    alerts = q.order_by(Alert.id.desc()).all()
    if f_scope == 'ddos':
        alerts = [a for a in alerts if any(k in (a.attack_type or '').lower() for k in ('ddos', 'dos', 'hulk', 'slowloris', 'portscan'))]
    elif f_scope == 'web':
        alerts = [a for a in alerts if any(k in (a.attack_type or '').lower() for k in ('sql', 'xss', 'ldap', 'xpath', 'command', 'traversal', 'ssti', 'web'))]

    lang = session.get('lang', 'id')
    clean_name = "".join(c for c in (site.name or 'website') if c.isalnum() or c in (' ', '_', '-')).strip().replace(' ', '_') or 'website'
    now_wib = (datetime.utcnow() + timedelta(hours=7)).strftime('%Y%m%d_%H%M%S')
    scope_tag = f"_{f_scope}" if f_scope in ('ddos', 'web') else ''

    rows_data = []
    for idx, a in enumerate(alerts, 1):
        if a.created_at:
            dt_wib = a.created_at + timedelta(hours=7)
            date_str = dt_wib.strftime('%d-%m-%Y')
            time_str = dt_wib.strftime('%H:%M:%S')
        else:
            date_str, time_str = '-', '-'

        conf_val = float(a.confidence_score or 0.0)
        rows_data.append({
            'no': idx,
            'alert_id': a.id,
            'website': site.name or '-',
            'date_str': date_str,
            'time_str': time_str,
            'attack_type': a.attack_type or '-',
            'severity': a.severity or '-',
            'status': a.status or 'Terdeteksi',
            'source_ip': a.source_ip or '-',
            'endpoint': urllib.parse.unquote(a.target_endpoint or '') or '-',
            'payload': urllib.parse.unquote(a.payload_sample or '') or '-',
            'pattern': a.pattern_detected or '-',
            'confidence_str': f"{conf_val:.1f}%",
            'detector': a.detector_source or 'Verix Engine',
            'notes': a.notes or '-',
        })

    # Default: Native Styled Excel (.xlsx) agar rapi di Microsoft Excel (tanpa #### & tanpa warning)
    if f_format != 'csv':
        xlsx_bytes = build_alerts_xlsx(site, rows_data, lang=lang, scope_label=f_scope)
        filename = f"verix_alerts_{clean_name}{scope_tag}_{now_wib}_WIB.xlsx"
        output = Response(
            xlsx_bytes,
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        )
        output.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        output.headers["X-Content-Type-Options"] = "nosniff"
        return output

    # Fallback: Raw CSV (?format=csv)
    sep_param = (request.args.get('sep') or '').lower()
    if sep_param in ('comma', ','):
        delim = ','
    elif sep_param in ('semi', 'semicolon', ';'):
        delim = ';'
    else:
        delim = ';' if lang != 'en' else ','

    si = StringIO()
    si.write('\ufeff')
    cw = csv.writer(si, delimiter=delim, quoting=csv.QUOTE_MINIMAL, lineterminator='\r\n')

    if lang == 'en':
        headers = [
            'No', 'Alert ID', 'Website', 'Date (WIB)', 'Time (WIB)',
            'Attack Type', 'Severity', 'Status', 'Source IP',
            'Target Endpoint', 'Payload Sample', 'Detected Pattern',
            'Confidence (%)', 'Detector Source', 'Notes'
        ]
    else:
        headers = [
            'No', 'ID Alert', 'Website', 'Tanggal (WIB)', 'Jam (WIB)',
            'Jenis Serangan', 'Tingkat Bahaya', 'Status', 'IP Sumber',
            'Endpoint Target', 'Sampel Payload', 'Pola Terdeteksi',
            'Keyakinan (%)', 'Sumber Detektor', 'Catatan'
        ]
    cw.writerow(headers)

    for r in rows_data:
        cw.writerow([
            r['no'],
            r['alert_id'],
            _safe_csv_cell(r['website']),
            r['date_str'],
            r['time_str'],
            _safe_csv_cell(r['attack_type']),
            _safe_csv_cell(r['severity']),
            _safe_csv_cell(r['status']),
            _safe_csv_cell(r['source_ip']),
            _safe_csv_cell(r['endpoint']),
            _safe_csv_cell(r['payload']),
            _safe_csv_cell(r['pattern']),
            r['confidence_str'],
            _safe_csv_cell(r['detector']),
            _safe_csv_cell(r['notes']),
        ])

    filename = f"verix_alerts_{clean_name}{scope_tag}_{now_wib}_WIB.csv"
    output = Response(si.getvalue().encode('utf-8'), mimetype='text/csv; charset=utf-8')
    output.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    output.headers["X-Content-Type-Options"] = "nosniff"
    return output


# ── Routes: Pengaturan Notifikasi Telegram User ──────────────────────────────
@app.route('/settings/telegram', methods=['GET', 'POST'])
@login_required
def telegram_settings():
    """Halaman pengaturan notifikasi Telegram untuk pemilik website (1-Bot platform mode)."""
    if getattr(current_user, 'is_superadmin', False):
        return redirect(url_for('superadmin.telegram_settings'))

    if request.method == 'POST':
        # Hanya simpan severity filter — bot token & chat ID tidak diisi manual lagi
        level = request.form.get('telegram_alert_level', 'Kritis').strip()
        current_user.telegram_alert_level = level if level in ('Kritis', 'Semua') else 'Kritis'
        db.session.commit()
        flash('Filter severity notifikasi berhasil disimpan.', 'success')
        return redirect(url_for('telegram_settings'))

    # Sertakan website aktif terakhir agar menu sidebar lengkap (Dashboard, Deteksi, AI Assistant, dll.) tetap tampil
    target_site_id = session.get('last_website_id') or getattr(current_user, 'last_selected_target_id', None)
    active_site = None
    if target_site_id:
        active_site = Website.query.filter_by(id=target_site_id, user_id=current_user.id).first()
    if not active_site:
        active_site = Website.query.filter_by(user_id=current_user.id).order_by(Website.id.desc()).first()

    bot_username = app.config.get('TELEGRAM_BOT_USERNAME', 'cyber_guard_id_bot')
    ctx_kwargs = {'site': active_site} if active_site else {}
    return render_template(
        'settings/telegram.html',
        is_superadmin_mode=False,
        form_action=url_for('telegram_settings'),
        test_url=url_for('telegram_test'),
        connect_url=url_for('telegram_connect'),
        disconnect_url=url_for('telegram_disconnect'),
        status_url=url_for('telegram_status'),
        bot_username=bot_username,
        **ctx_kwargs,
    )


@app.route('/settings/telegram/connect')
@login_required
def telegram_connect():
    """Generate deep-link token dan redirect user ke t.me/bot?start=link_<token>."""
    if getattr(current_user, 'is_superadmin', False):
        return redirect(url_for('superadmin.telegram_settings'))

    from services.telegram_listener import generate_link_token
    token = generate_link_token()
    current_user.telegram_link_token = token
    current_user.telegram_enabled = False  # reset sampai listener konfirmasi
    current_user.telegram_chat_id = ''
    db.session.commit()

    bot_username = app.config.get('TELEGRAM_BOT_USERNAME', 'cyber_guard_id_bot')
    tg_url = f"https://t.me/{bot_username}?start=link_{token}"
    return redirect(tg_url)


@app.route('/settings/telegram/disconnect', methods=['POST'])
@login_required
def telegram_disconnect():
    """Putuskan koneksi Telegram user."""
    if getattr(current_user, 'is_superadmin', False):
        return redirect(url_for('superadmin.telegram_settings'))

    current_user.telegram_chat_id = ''
    current_user.telegram_enabled = False
    current_user.telegram_link_token = None
    db.session.commit()
    flash('Koneksi Telegram berhasil diputus.', 'info')
    return redirect(url_for('telegram_settings'))


@app.route('/settings/telegram/status')
@login_required
def telegram_status():
    """AJAX: cek apakah Telegram sudah terhubung (polling dari halaman connect)."""
    if getattr(current_user, 'is_superadmin', False):
        return jsonify({'connected': False}), 403
    # Reload dari DB agar fresh
    db.session.refresh(current_user)
    connected = bool(current_user.telegram_enabled and current_user.telegram_chat_id)
    return jsonify({'connected': connected})


@app.route('/settings/telegram/test', methods=['POST'])
@login_required
def telegram_test():
    """Uji pengiriman pesan Telegram untuk akun pengguna standar."""
    if getattr(current_user, 'is_superadmin', False):
        return redirect(url_for('superadmin.telegram_test'))
    data = request.get_json(silent=True) or {}
    token = (data.get('bot_token') or current_user.telegram_bot_token or app.config.get('TELEGRAM_BOT_TOKEN') or '').strip()
    chat_id = (data.get('chat_id') or current_user.telegram_chat_id or '').strip()
    ok, msg = TelegramService.test_connection(token, chat_id, scope_label='Seluruh Website Milik Anda')
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


def ensure_database_exists():
    """Memastikan database MySQL dibuat otomatis di XAMPP jika belum ada."""
    try:
        import pymysql
        user = app.config.get('DB_USER', 'root')
        password = app.config.get('DB_PASSWORD', '')
        host = app.config.get('DB_HOST', '127.0.0.1')
        port = int(app.config.get('DB_PORT', 3306))
        dbname = app.config.get('DB_NAME', 'nids_monitor')

        conn = pymysql.connect(host=host, port=port, user=user, password=password)
        with conn.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[INFO] Auto-create database check: {e}")


def ensure_schema_updates():
    """Pastikan kolom tambahan untuk governance Superadmin tersedia pada tabel eksisting."""
    from sqlalchemy import text, inspect
    inspector = inspect(db.engine)
    dialect = db.engine.dialect.name
    bool_true = 'TRUE' if dialect == 'postgresql' else '1'
    bool_false = 'FALSE' if dialect == 'postgresql' else '0'

    alter_stmts = []
    if 'users' in inspector.get_table_names():
        user_cols = {c['name'] for c in inspector.get_columns('users')}
        if 'is_active_account' not in user_cols:
            alter_stmts.append(f"ALTER TABLE users ADD COLUMN is_active_account BOOLEAN NOT NULL DEFAULT {bool_true}")
        if 'max_websites' not in user_cols:
            alter_stmts.append("ALTER TABLE users ADD COLUMN max_websites INTEGER NOT NULL DEFAULT 1")
        if 'llm_daily_limit' not in user_cols:
            alter_stmts.append("ALTER TABLE users ADD COLUMN llm_daily_limit INTEGER NOT NULL DEFAULT 50")
        if 'telegram_link_token' not in user_cols:
            alter_stmts.append("ALTER TABLE users ADD COLUMN telegram_link_token VARCHAR(64)")

    if 'websites' in inspector.get_table_names():
        site_cols = {c['name'] for c in inspector.get_columns('websites')}
        if 'is_suspended' not in site_cols:
            alter_stmts.append(f"ALTER TABLE websites ADD COLUMN is_suspended BOOLEAN NOT NULL DEFAULT {bool_false}")
        if 'protection_mode' not in site_cols:
            alter_stmts.append("ALTER TABLE websites ADD COLUMN protection_mode VARCHAR(30) NOT NULL DEFAULT 'unconfigured'")
        if 'monitoring_enabled' not in site_cols:
            alter_stmts.append(f"ALTER TABLE websites ADD COLUMN monitoring_enabled BOOLEAN NOT NULL DEFAULT {bool_true}")

    if alter_stmts:
        with db.engine.connect() as conn:
            for stmt in alter_stmts:
                conn.execute(text(stmt))
            conn.commit()


@app.cli.command('create-superadmin')
def cli_create_superadmin():
    """CLI interaktif untuk membuat atau mempromosikan akun Superadmin."""
    import getpass
    email = input('Email Superadmin: ').strip()
    full_name = input('Nama Lengkap: ').strip() or 'Platform Superadmin'
    password = getpass.getpass('Password (min 8 karakter): ')
    if not email or len(password) < 8:
        print('[ERROR] Email wajib diisi dan password minimal 8 karakter.')
        return

    with app.app_context():
        db.create_all()
        ensure_schema_updates()
        user = User.query.filter_by(email=email).first()
        if user:
            user.role = 'superadmin'
            user.is_active_account = True
            user.max_websites = 10
            user.llm_daily_limit = 500
            user.set_password(password)
            db.session.commit()
            print(f'[OK] Akun eksisting {email} dipromosikan menjadi superadmin.')
        else:
            username = email.split('@')[0] or 'superadmin'
            base = username
            c = 1
            while User.query.filter_by(username=username).first():
                username = f"{base}{c}"
                c += 1
            user = User(
                username=username,
                full_name=full_name,
                email=email,
                role='superadmin',
                is_active_account=True,
                max_websites=10,
                llm_daily_limit=500,
            )
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            print(f'[OK] Akun Superadmin {email} berhasil dibuat.')


# Jalankan Telegram 1-Click Bot listener saat produksi di Gunicorn (1 worker, multi-thread)
if os.environ.get('VERIX_START_TELEGRAM') == '1':
    telegram_listener.start(app)


# ── Bootstrap DB & Run ────────────────────────────────────────────────────────
if __name__ == '__main__':
    ensure_database_exists()
    with app.app_context():
        db.create_all()
        ensure_schema_updates()
        print("[OK] Database siap.")
    # Jalankan background listener hanya di proses utama serving (hindari double-polling saat debug reloader aktif)
    debug_mode = os.environ.get('FLASK_DEBUG', '0').lower() in ('1', 'true', 'yes')
    if (not debug_mode) or (os.environ.get('WERKZEUG_RUN_MAIN') == 'true'):
        telegram_listener.start(app)
    app.run(debug=debug_mode, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
