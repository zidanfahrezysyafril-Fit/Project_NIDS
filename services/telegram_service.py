import html
import logging
import threading
import time
import requests

from config import Config

logger = logging.getLogger(__name__)


class TelegramService:
    """Pengirim notifikasi insiden ke Telegram Bot API dengan anti-spam cooldown & pengiriman asinkron."""

    COOLDOWN_SECONDS = 45
    _cooldown_lock = threading.Lock()
    _cooldown_cache = {}

    @classmethod
    def _should_skip_cooldown(cls, key, cooldown_sec=None):
        """Mencegah spam / rate-limit Telegram saat terjadi burst atau serangan DDoS beruntun."""
        window = cls.COOLDOWN_SECONDS if cooldown_sec is None else cooldown_sec
        now = time.time()
        with cls._cooldown_lock:
            last_ts = cls._cooldown_cache.get(key)
            if last_ts is not None and (now - last_ts) < window:
                return True
            cls._cooldown_cache[key] = now
            if len(cls._cooldown_cache) > 500:
                cutoff = now - max(window, 60)
                cls._cooldown_cache = {
                    k: v for k, v in cls._cooldown_cache.items() if v >= cutoff
                }
            return False

    @staticmethod
    def send_message(bot_token, chat_id, message_text, parse_mode='HTML'):
        """Mengirim satu pesan teks melalui Telegram Bot API."""
        if not bot_token or not chat_id:
            logger.warning("Telegram send skipped: Missing bot_token or chat_id.")
            return False, "Token bot atau Chat ID belum dikonfigurasi."

        endpoint = f"https://api.telegram.org/bot{bot_token.strip()}/sendMessage"
        payload = {
            'chat_id': str(chat_id).strip(),
            'text': message_text,
        }
        if parse_mode:
            payload['parse_mode'] = parse_mode

        try:
            response = requests.post(endpoint, json=payload, timeout=5)
            data = response.json()
            if response.status_code == 200 and data.get('ok'):
                return True, "Pesan notifikasi Telegram berhasil terkirim."

            err_desc = data.get('description', 'Telegram API returned error.')
            # Fallback kirim plain text jika entitas HTML/Markdown ditolak Telegram
            if parse_mode and 'parse entities' in err_desc.lower():
                plain_payload = {
                    'chat_id': str(chat_id).strip(),
                    'text': message_text,
                }
                retry_resp = requests.post(endpoint, json=plain_payload, timeout=5)
                retry_data = retry_resp.json()
                if retry_resp.status_code == 200 and retry_data.get('ok'):
                    return True, "Pesan notifikasi Telegram berhasil terkirim."

            logger.error(f"Telegram API error: {err_desc}")
            return False, f"Telegram API error: {err_desc}"
        except requests.exceptions.Timeout:
            logger.error("Telegram API request timed out.")
            return False, "Waktu koneksi ke Telegram API habis (timeout)."
        except Exception as e:
            logger.error(f"Failed to send Telegram message: {e}")
            return False, f"Gagal mengirim pesan: {str(e)}"

    @classmethod
    def _dispatch_async(cls, bot_token, chat_id, msg):
        """Menjalankan pengiriman HTTP ke Telegram di thread daemon agar tidak memblokir request web."""
        def _worker():
            try:
                cls.send_message(bot_token, chat_id, msg, parse_mode='HTML')
            except Exception as exc:
                logger.error(f"Async Telegram worker error: {exc}")

        t = threading.Thread(target=_worker, daemon=True)
        t.start()

    @classmethod
    def _build_website_alert_html(cls, website_name, target_url, attack_type, severity,
                                  confidence_score, detector_source, source_ip,
                                  target_endpoint, pattern_detected='', payload_sample='',
                                  status='Terdeteksi'):
        esc = html.escape
        level_tag = "KRITIS" if severity == "Kritis" else ("TINGGI" if severity == "Tinggi" else "PERINGATAN")
        lines = [
            f"<b>[NIDS MONITOR] ALERT {esc(level_tag)}</b>",
            f"<b>Website:</b> <code>{esc(str(website_name))}</code> ({esc(str(target_url))})",
            f"<b>Serangan:</b> <b>{esc(str(attack_type))}</b> | Status: <code>{esc(str(status))}</code>",
            f"<b>Confidence:</b> <code>{float(confidence_score or 0):.1f}%</code> | Detektor: <code>{esc(str(detector_source or '-'))}</code>",
            f"<b>IP Penyerang:</b> <code>{esc(str(source_ip or '-'))}</code>",
            f"<b>Endpoint:</b> <code>{esc(str(target_endpoint or '/')[:120])}</code>",
        ]
        if pattern_detected:
            lines.append(f"<b>Pola:</b> <code>{esc(str(pattern_detected)[:140])}</code>")
        if payload_sample:
            lines.append(f"<b>Payload:</b> <code>{esc(str(payload_sample)[:120])}</code>")
        lines.append("")
        lines.append("<i>Buka dashboard NIDS Monitor untuk detail insiden dan panduan mitigasi.</i>")
        return "\n".join(lines)

    @classmethod
    def send_alert_notification(cls, user, website, alert):
        """Mengirim notifikasi alert website user (sinkron, mengembalikan status bool & pesan)."""
        if not user or getattr(user, 'is_superadmin', False) or not user.telegram_enabled:
            return False, "Notifikasi Telegram dinonaktifkan atau bukan target pemilik website."

        if user.telegram_alert_level == 'Kritis' and alert.severity != 'Kritis':
            return False, f"Alert dilewati karena level '{alert.severity}' di bawah filter 'Kritis'."

        bot_token = (user.telegram_bot_token or Config.TELEGRAM_BOT_TOKEN or "").strip()
        chat_id = (user.telegram_chat_id or "").strip()
        if not bot_token or not chat_id:
            return False, "Pengaturan bot Telegram pengguna belum lengkap."

        msg = cls._build_website_alert_html(
            website_name=website.name,
            target_url=website.target_url,
            attack_type=alert.attack_type,
            severity=alert.severity,
            confidence_score=alert.confidence_score,
            detector_source=alert.detector_source,
            source_ip=alert.source_ip,
            target_endpoint=alert.target_endpoint,
            pattern_detected=alert.pattern_detected,
            payload_sample=alert.payload_sample,
            status=alert.status,
        )
        return cls.send_message(bot_token, chat_id, msg, parse_mode='HTML')

    @classmethod
    def send_alert_notification_async(cls, user, website, alert):
        """Mengirim alert Telegram untuk pemilik website secara asinkron dengan anti-spam cooldown."""
        if not user or getattr(user, 'is_superadmin', False) or not user.telegram_enabled:
            return False
        if user.telegram_alert_level == 'Kritis' and alert.severity != 'Kritis':
            return False

        bot_token = (user.telegram_bot_token or Config.TELEGRAM_BOT_TOKEN or "").strip()
        chat_id = (user.telegram_chat_id or "").strip()
        if not bot_token or not chat_id:
            return False

        cd_key = ('site', user.id, website.id, alert.attack_type, alert.source_ip)
        if cls._should_skip_cooldown(cd_key):
            return False

        msg = cls._build_website_alert_html(
            website_name=website.name,
            target_url=website.target_url,
            attack_type=alert.attack_type,
            severity=alert.severity,
            confidence_score=alert.confidence_score,
            detector_source=alert.detector_source,
            source_ip=alert.source_ip,
            target_endpoint=alert.target_endpoint,
            pattern_detected=alert.pattern_detected,
            payload_sample=alert.payload_sample,
            status=alert.status,
        )
        cls._dispatch_async(bot_token, chat_id, msg)
        return True

    @classmethod
    def send_platform_attack_notification_async(cls, flask_app, attack_type, severity, source_ip,
                                               target_path, pattern='', confidence=95.0, payload_sample=''):
        """
        Khusus Superadmin: hanya mengirim notifikasi Telegram ketika platform/website NIDS Monitor
        ini sendiri menjadi target serangan (brute force portal, SQLi/XSS ke NIDS, scanner, flood).
        """
        if not flask_app:
            return False

        esc = html.escape
        try:
            with flask_app.app_context():
                from models import User
                superadmins = User.query.filter_by(
                    role='superadmin',
                    is_active_account=True,
                    telegram_enabled=True
                ).all()
                targets = []
                for sa in superadmins:
                    if sa.telegram_alert_level == 'Kritis' and severity != 'Kritis':
                        continue
                    tok = (sa.telegram_bot_token or Config.TELEGRAM_BOT_TOKEN or '').strip()
                    cid = (sa.telegram_chat_id or '').strip()
                    if tok and cid:
                        targets.append((sa.id, tok, cid))
        except Exception as exc:
            logger.error(f"Failed querying superadmin telegram targets: {exc}")
            return False

        if not targets:
            return False

        lines = [
            f"<b>[NIDS PLATFORM SHIELD] SERANGAN KE WEBSITE NIDS</b>",
            f"<b>Level:</b> <code>{esc(str(severity).upper())}</code> | <b>Jenis:</b> <b>{esc(str(attack_type))}</b>",
            f"<b>IP Penyerang:</b> <code>{esc(str(source_ip))}</code>",
            f"<b>Path Target NIDS:</b> <code>{esc(str(target_path)[:140])}</code>",
            f"<b>Confidence:</b> <code>{float(confidence):.1f}%</code>",
        ]
        if pattern:
            lines.append(f"<b>Deteksi:</b> <code>{esc(str(pattern)[:150])}</code>")
        if payload_sample:
            lines.append(f"<b>Sampel:</b> <code>{esc(str(payload_sample)[:120])}</code>")
        lines.append("")
        lines.append("<i>Tercatat otomatis di Engine &amp; Audit Platform Superadmin.</i>")
        msg = "\n".join(lines)

        sent_any = False
        for sa_id, tok, cid in targets:
            cd_key = ('platform', sa_id, attack_type, source_ip)
            if cls._should_skip_cooldown(cd_key, cooldown_sec=45):
                continue
            cls._dispatch_async(tok, cid, msg)
            sent_any = True
        return sent_any

    @classmethod
    def test_connection(cls, bot_token, chat_id, scope_label='Website User'):
        """Mengirim pesan uji koneksi untuk memverifikasi Bot Token dan Chat ID."""
        esc = html.escape
        test_msg = (
            f"<b>NIDS MONITOR — TES KONEKSI TELEGRAM BERHASIL</b>\n"
            f"<b>Status:</b> Terhubung\n"
            f"<b>Cakupan Alert:</b> <code>{esc(scope_label)}</code>\n\n"
            f"Notifikasi insiden serangan real-time siap dikirim ke chat ini."
        )
        return cls.send_message(bot_token, chat_id, test_msg, parse_mode='HTML')
