"""
Verix Email OTP Delivery Service (Gmail SMTP).

Mengirim kode verifikasi OTP 6 digit ke Gmail pengguna baru dengan nama pengirim
"Verix Developer" melalui Gmail SMTP (STARTTLS 587 / SSL 465) menggunakan soket
IPv4-first agar stabil di VPS NAT.
"""

import logging
import smtplib
import socket
import ssl
from email.message import EmailMessage
from email.utils import formataddr

logger = logging.getLogger(__name__)


class _IPv4FirstSMTP(smtplib.SMTP):
    """SMTP client yang memprioritaskan IPv4 agar koneksi ke smtp.gmail.com tidak hang di VPS NAT."""
    def _get_socket(self, host, port, timeout):
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                ipv4_addr = infos[0][4][0]
                return socket.create_connection((ipv4_addr, port), timeout, self.source_address)
        except Exception:
            pass
        return super()._get_socket(host, port, timeout)


class _IPv4FirstSMTPSSL(smtplib.SMTP_SSL):
    """SMTP_SSL client yang memprioritaskan IPv4 dengan SNI hostname asli."""
    def _get_socket(self, host, port, timeout):
        raw_sock = None
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                raw_sock = socket.create_connection((infos[0][4][0], port), timeout, self.source_address)
        except Exception:
            raw_sock = None
        if raw_sock is None:
            raw_sock = socket.create_connection((host, port), timeout, self.source_address)
        return self.context.wrap_socket(raw_sock, server_hostname=self._host)


def send_otp_email(app_config, to_email: str, full_name: str, otp_code: str, lang: str = 'id'):
    """
    Kirim email HTML & teks OTP 6 digit ke alamat Gmail tujuan.
    Mengembalikan tuple (success: bool, error_message: str).
    """
    smtp_host = (app_config.get('SMTP_HOST') or 'smtp.gmail.com').strip()
    smtp_port = int(app_config.get('SMTP_PORT') or 587)
    smtp_user = (app_config.get('SMTP_USER') or '').strip()
    smtp_pass = (app_config.get('SMTP_PASSWORD') or '').replace(' ', '').strip()
    sender_name = (app_config.get('SMTP_SENDER_NAME') or 'Verix Developer').strip()

    if not smtp_user or not smtp_pass:
        logger.error("[SMTP] Konfigurasi SMTP_USER atau SMTP_PASSWORD belum terisi di .env server.")
        msg = (
            'Email verification service is temporarily unavailable. Please try again later or sign in with Google.'
            if lang == 'en'
            else 'Layanan verifikasi email sedang tidak tersedia sementara. Silakan coba lagi nanti atau masuk dengan Google.'
        )
        return False, msg

    display_name = (full_name or to_email.split('@')[0] or 'User').strip()

    if lang == 'en':
        subject = f'{otp_code} - Your Verix Account Verification Code'
        plain_body = (
            f'Hello {display_name},\n\n'
            f'Your Verix account verification OTP code is: {otp_code}\n\n'
            f'This code is valid for 10 minutes. Never share this code with anyone.\n'
            f'If you did not request this registration, please ignore this email.\n\n'
            f'- {sender_name}'
        )
        heading = 'Verify Your Verix Account'
        intro = f'Hello <strong>{display_name}</strong>, use the 6-digit OTP code below to complete your Verix analyst account registration:'
        validity = 'Valid for <strong>10 minutes</strong>. Do not share this code with anyone.'
        ignore_note = 'If you did not request to register on Verix, you can safely ignore this email.'
    else:
        subject = f'{otp_code} - Kode Verifikasi OTP Akun Verix'
        plain_body = (
            f'Halo {display_name},\n\n'
            f'Kode OTP verifikasi pendaftaran akun Verix Anda adalah: {otp_code}\n\n'
            f'Kode ini berlaku selama 10 menit. Jangan bagikan kode ini kepada siapa pun.\n'
            f'Jika Anda tidak merasa mendaftar di Verix, abaikan email ini.\n\n'
            f'- {sender_name}'
        )
        heading = 'Verifikasi Pendaftaran Akun Verix'
        intro = f'Halo <strong>{display_name}</strong>, gunakan kode OTP 6 digit di bawah ini untuk menyelesaikan pendaftaran akun analis Verix Anda:'
        validity = 'Berlaku selama <strong>10 menit</strong>. Jangan pernah membagikan kode ini kepada siapa pun.'
        ignore_note = 'Jika Anda tidak merasa mendaftar di Verix, silakan abaikan email ini.'

    html_body = f"""<!DOCTYPE html>
<html lang="{lang}">
<body style="margin:0;padding:24px;background:#F3F7F5;font-family:Inter,-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color:#0C1A16;">
  <div style="max-width:520px;margin:0 auto;background:#FFFFFF;border:1px solid #DCE7E2;border-radius:16px;overflow:hidden;box-shadow:0 12px 32px rgba(6,78,59,0.08);">
    <div style="background:linear-gradient(135deg,#06110E 0%,#064E3B 100%);padding:22px 26px;color:#FFFFFF;">
      <div style="font-size:20px;font-weight:800;letter-spacing:-0.02em;">Veri<span style="color:#34D399;">x</span></div>
      <div style="font-size:12px;color:#A7F3D0;margin-top:4px;">{sender_name} - Multi-Tier NIDS &amp; WAF</div>
    </div>
    <div style="padding:26px;">
      <h2 style="margin:0 0 10px;font-size:19px;color:#0C1A16;">{heading}</h2>
      <p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:#425B53;">{intro}</p>
      <div style="background:#ECFDF5;border:1.5px dashed #10B981;border-radius:12px;padding:18px;text-align:center;margin:0 0 18px;">
        <div style="font-family:JetBrains Mono,Consolas,monospace;font-size:32px;font-weight:800;letter-spacing:8px;color:#065F46;">{otp_code}</div>
      </div>
      <p style="margin:0 0 12px;font-size:12.5px;line-height:1.55;color:#425B53;">{validity}</p>
      <p style="margin:0;font-size:12px;line-height:1.5;color:#6C857D;">{ignore_note}</p>
    </div>
    <div style="background:#F8FBFA;border-top:1px solid #DCE7E2;padding:14px 26px;font-size:11.5px;color:#6C857D;text-align:center;">
      Sent by {sender_name} ({smtp_user})
    </div>
  </div>
</body>
</html>"""

    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = formataddr((sender_name, smtp_user))
    msg['To'] = to_email
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype='html')

    ports_to_try = [smtp_port, 465 if smtp_port != 465 else 587]
    last_exc = None
    ctx = ssl.create_default_context()
    for p in ports_to_try:
        try:
            if p == 465:
                with _IPv4FirstSMTPSSL(smtp_host, p, timeout=10, context=ctx) as srv:
                    srv.login(smtp_user, smtp_pass)
                    srv.send_message(msg)
            else:
                with _IPv4FirstSMTP(smtp_host, p, timeout=10) as srv:
                    srv.ehlo()
                    srv.starttls(context=ctx)
                    srv.ehlo()
                    srv.login(smtp_user, smtp_pass)
                    srv.send_message(msg)
            return True, ''
        except smtplib.SMTPAuthenticationError as exc:
            logger.error(f"[SMTP] Autentikasi Gmail gagal untuk {smtp_user} (port {p}): {exc}")
            err = (
                'Unable to send the verification code right now. Please try again later.'
                if lang == 'en'
                else 'Kode verifikasi belum dapat dikirim saat ini. Silakan coba beberapa saat lagi.'
            )
            return False, err
        except Exception as exc:
            last_exc = exc
            logger.warning(f"[SMTP] Port {p} gagal ({exc}), mencoba fallback...")
            continue

    logger.error(f"[SMTP] Semua port SMTP gagal mengirim OTP ke {to_email}: {last_exc}")
    err = (
        'Failed to send the verification code. Please try again in a moment.'
        if lang == 'en'
        else 'Gagal mengirim kode verifikasi email. Silakan coba beberapa saat lagi.'
    )
    return False, err
