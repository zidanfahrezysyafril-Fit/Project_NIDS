"""
Platform Self-Defense Guard untuk website NIDS Monitor sendiri.
Mendeteksi serangan langsung ke aplikasi/server NIDS (bukan traffic /gateway website tenant):
  1. Scanner / Path Traversal (.env, wp-login.php, /etc/passwd, ../)
  2. SQLi / XSS Probe pada endpoint NIDS Monitor
  3. Brute-Force Login (/login & /superadmin/login)
  4. HTTP Flood terhadap endpoint NIDS

Insiden terhadap NIDS dicatat di AdminAuditLog dan dikirim ke Telegram Superadmin
(sesuai kebijakan: Superadmin menerima Telegram khusus serangan terhadap website NIDS saja).
"""

import re
import threading
import time
from collections import defaultdict, deque

from flask import render_template, request

from detectors.ddos_detector import ddos_detector
from detectors.web_attack_detector import web_attack_detector
from services.telegram_service import TelegramService
from utils.auth import log_admin_action

# Path milik NIDS yang memang sengaja menerima/simulasi traffic/payload website user (dikecualikan)
EXCLUDED_PREFIXES = (
    '/static/',
    '/gateway/',
    '/api/ingest',
    '/api/test-payload',
    '/api/simulate/',
    '/api/sniffer/simulate',
    '/api/ai/chat',
    '/assistant/',
    '/analyze/',
    '/superadmin/datasets/',
)

SCANNER_PROBE_PATTERNS = [
    (r'(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)', 'Path Traversal Probe (../)'),
    (r'(?i)(/\.env|/\.git/|/\.htaccess|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/etc/passwd|/proc/self)', 'Sensitive File / Scanner Probe'),
    (r'(?i)(cmd\.exe|/bin/sh|/bin/bash|powershell\s+-|wget\s+http|curl\s+http)', 'Command Execution / RCE Probe'),
]

_login_fail_lock = threading.Lock()
_login_failures = defaultdict(deque)  # ip -> deque[timestamps]
_PLATFORM_DDOS_SITE_ID = 0


def get_client_ip():
    fwd = request.headers.get('X-Forwarded-For', '')
    if fwd:
        return fwd.split(',')[0].strip()[:50]
    return (request.remote_addr or '127.0.0.1')[:50]


def _emit_platform_attack(flask_app, attack_type, severity, source_ip, target_path,
                          pattern, confidence=95.0, payload_sample='', blocked=True):
    """Catat insiden platform ke AdminAuditLog & kirim Telegram ke Superadmin."""
    status_label = 'Diblokir (403/429)' if blocked else 'Terdeteksi'
    details = (
        f"[{attack_type}] Serangan terhadap platform NIDS Monitor di {target_path} "
        f"dari IP {source_ip} ({pattern}) — Status: {status_label}"
    )
    try:
        log_admin_action(
            action='PLATFORM_ATTACK_DETECTED',
            target_type='PlatformNIDS',
            target_id=attack_type,
            details=details[:500]
        )
    except Exception:
        pass

    TelegramService.send_platform_attack_notification_async(
        flask_app=flask_app,
        attack_type=attack_type,
        severity=severity,
        source_ip=source_ip,
        target_path=target_path,
        pattern=pattern,
        confidence=confidence,
        payload_sample=payload_sample,
    )


def record_failed_login(flask_app, portal_name, email=''):
    """Melacak percobaan login gagal berulang pada /login atau /superadmin/login."""
    ip = get_client_ip()
    now = time.time()
    cutoff = now - 120.0
    fail_count = 0

    with _login_fail_lock:
        q = _login_failures[ip]
        while q and q[0] < cutoff:
            q.popleft()
        q.append(now)
        fail_count = len(q)

    if fail_count >= 5:
        _emit_platform_attack(
            flask_app=flask_app,
            attack_type='Brute Force Login NIDS',
            severity='Kritis',
            source_ip=ip,
            target_path=request.path,
            pattern=f'{fail_count}x gagal login pada portal {portal_name} dalam 120 detik',
            confidence=96.0,
            payload_sample=f'Target email: {email}' if email else '',
            blocked=False,
        )


def inspect_platform_request(flask_app):
    """Hook before_request untuk mendeteksi serangan langsung ke aplikasi NIDS Monitor."""
    path = request.path or '/'
    if path == '/favicon.ico' or any(path.startswith(p) for p in EXCLUDED_PREFIXES):
        return None

    client_ip = get_client_ip()
    qs = request.query_string.decode('utf-8', errors='replace') if request.query_string else ''
    full_uri = f"{path}?{qs}" if qs else path

    # 1. Cek Flood / DDoS ke server NIDS sendiri (menggunakan website_id=0 khusus platform)
    # Abaikan polling status background normal di dashboard/superadmin
    if path not in ('/superadmin/api/live-alerts', '/api/sniffer/status', '/api/model-status') and not path.startswith('/api/alerts/'):
        ddos_detector.record_request(_PLATFORM_DDOS_SITE_ID, client_ip)
        is_ddos, rate_count, ddos_conf = ddos_detector.evaluate_ip_rate(
            _PLATFORM_DDOS_SITE_ID, client_ip, threshold_req=120, window_sec=10
        )
        if is_ddos:
            _emit_platform_attack(
                flask_app=flask_app,
                attack_type='DDoS Platform NIDS',
                severity='Kritis',
                source_ip=client_ip,
                target_path=full_uri,
                pattern=f'Lonjakan {rate_count} request dalam 10 detik langsung ke NIDS Monitor',
                confidence=ddos_conf,
                payload_sample=f'Rate: {rate_count} req / 10s',
                blocked=True,
            )
            return render_template(
                'gateway_blocked.html',
                status_code=429,
                reason='DDoS Flood terhadap Server NIDS Monitor',
                ip=client_ip,
                uri=full_uri,
                payload=None,
            ), 429

    # 2. Cek Path Traversal / Scanner / Command Probe
    body_text = ''
    if request.method in ('POST', 'PUT', 'PATCH'):
        try:
            body_text = request.get_data(as_text=True) or ''
        except Exception:
            body_text = ''

    combined = f"{full_uri} {body_text[:1500]}"
    for pattern, desc in SCANNER_PROBE_PATTERNS:
        m = re.search(pattern, combined)
        if m:
            sample = m.group(0)[:120]
            _emit_platform_attack(
                flask_app=flask_app,
                attack_type='Platform Scanner / Traversal',
                severity='Kritis',
                source_ip=client_ip,
                target_path=full_uri,
                pattern=desc,
                confidence=97.0,
                payload_sample=sample,
                blocked=True,
            )
            return render_template(
                'gateway_blocked.html',
                reason=f'Ancaman {desc} ke Server NIDS',
                ip=client_ip,
                uri=full_uri,
                payload=sample,
            ), 403

    # 3. Cek SQLi / XSS Probe pada endpoint NIDS Monitor (URI, Query, & Form Login/Register/Search)
    # Untuk mencegah false positive saat admin edit/simpan URL panjang atau CSRF, batasi post_body inspect ke form fields ringkas
    auth_post_sample = ''
    if path in ('/login', '/register', '/superadmin/login'):
        if request.form:
            auth_post_sample = "\n".join(str(v) for v in request.form.values())[:1500]
        else:
            auth_post_sample = body_text[:1500]
    is_attack, attack_type, pattern_desc, conf_score, payload_sample = web_attack_detector.inspect_request(
        uri=full_uri,
        method=request.method,
        post_body=auth_post_sample,
    )
    if is_attack:
        norm_type = 'XSS Platform NIDS' if 'XSS' in attack_type else ('SQL Injection Platform NIDS' if 'SQL' in attack_type else f'{attack_type} Platform NIDS')
        _emit_platform_attack(
            flask_app=flask_app,
            attack_type=norm_type,
            severity='Kritis',
            source_ip=client_ip,
            target_path=full_uri,
            pattern=pattern_desc,
            confidence=conf_score,
            payload_sample=payload_sample,
            blocked=True,
        )
        return render_template(
            'gateway_blocked.html',
            reason=f'Ancaman {norm_type} Terdeteksi',
            ip=client_ip,
            uri=full_uri,
            payload=payload_sample,
        ), 403

    return None
