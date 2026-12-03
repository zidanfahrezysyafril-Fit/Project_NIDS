"""Authentication, role enforcement, and audit logging helpers."""

from functools import wraps
from flask import abort, jsonify, request
from flask_login import current_user, login_required


def superadmin_required(f):
    """Restrict access strictly to active users with role == 'superadmin'."""
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if not current_user.is_active or not getattr(current_user, 'is_superadmin', False):
            if '/api/' in request.path or request.is_json:
                return jsonify({'error': 'Akses ditolak: hak akses Superadmin diperlukan.'}), 403
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


def log_admin_action(action, target_type='', target_id='', details='', actor=None, commit=True):
    """Record a privileged or security-relevant action into AdminAuditLog."""
    from models import db, AdminAuditLog

    user_obj = actor if actor is not None else (current_user if current_user.is_authenticated else None)
    actor_id = getattr(user_obj, 'id', None)
    actor_email = getattr(user_obj, 'email', '') if user_obj else 'anonymous'
    client_ip = (request.headers.get('X-Forwarded-For', request.remote_addr or '') or '').split(',')[0].strip()

    entry = AdminAuditLog(
        actor_user_id=actor_id,
        actor_email=actor_email[:120],
        action=str(action)[:80],
        target_type=str(target_type)[:50],
        target_id=str(target_id)[:64] if target_id is not None else '',
        details=str(details),
        ip_address=client_ip[:50],
    )
    db.session.add(entry)
    if commit:
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
    return entry

