"""
telegram_listener.py
====================
Background thread polling getUpdates untuk fitur 1-click Telegram connect.

Cara kerja:
  1. User klik "Hubungkan Telegram" -> sistem buat link_token unik, simpan ke DB
  2. User membuka t.me/cyber_guard_id_bot?start=link_<token> -> tekan START di Telegram
  3. Bot menerima update "/start link_<token>" dari getUpdates
  4. Thread ini mencocokkan token -> update telegram_chat_id + telegram_enabled = True
  5. Bot kirim pesan selamat datang ke user
"""

import html
import logging
import secrets
import threading
import time

import requests

logger = logging.getLogger(__name__)

# Singleton state
_listener_thread: threading.Thread | None = None
_stop_event = threading.Event()
_offset = 0  # Telegram getUpdates offset


def _get_updates(bot_token: str, offset: int, timeout: int = 25) -> list:
    """Fetch pending updates from Telegram getUpdates (long-poll)."""
    try:
        url = f"https://api.telegram.org/bot{bot_token}/getUpdates"
        resp = requests.get(url, params={"offset": offset, "timeout": timeout}, timeout=timeout + 5)
        if resp.status_code == 409:
            logger.warning("[TelegramListener] 409 Conflict (another poller active). Sleeping 5s.")
            time.sleep(5)
            return []
        data = resp.json()
        if data.get("ok"):
            return data.get("result", [])
    except Exception as exc:
        logger.warning("[TelegramListener] getUpdates error: %s", exc)
        time.sleep(3)
    return []


def _send_reply(bot_token: str, chat_id: int | str, text: str) -> None:
    """Kirim pesan HTML ke chat Telegram."""
    try:
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        requests.post(url, json={"chat_id": str(chat_id), "text": text, "parse_mode": "HTML"}, timeout=5)
    except Exception as exc:
        logger.warning("[TelegramListener] send_reply error: %s", exc)


def _send_welcome(bot_token: str, chat_id: int | str, username: str) -> None:
    """Kirim pesan selamat datang ke user yang baru connect."""
    safe_name = html.escape(str(username or "Pengguna"))
    text = (
        f"<b>Telegram berhasil terhubung!</b>\n\n"
        f"Halo <b>{safe_name}</b>, akun NIDS kamu kini terhubung ke bot ini.\n"
        f"Kamu akan menerima notifikasi serangan siber secara real-time di sini.\n\n"
        f"<i>Gunakan menu Notifikasi Telegram di dashboard untuk mengubah filter severity atau memutus koneksi.</i>"
    )
    _send_reply(bot_token, chat_id, text)


def _process_update(update: dict, bot_token: str, app_ctx) -> None:
    """Proses satu update: cek /start link_<token> dan update DB."""
    global _offset

    update_id = update.get("update_id", 0)
    _offset = update_id + 1  # advance offset regardless

    message = update.get("message") or update.get("channel_post")
    if not message:
        return

    text = (message.get("text") or "").strip()
    chat = message.get("chat", {})
    chat_id = chat.get("id")
    if not chat_id:
        return

    from_user = message.get("from", {})
    sender_name = from_user.get("first_name", "") or from_user.get("username", "Pengguna")

    # Handle plain /start without deep-link token
    if text == "/start":
        _send_reply(
            bot_token,
            chat_id,
            "Halo! Untuk menghubungkan akun NIDS kamu, silakan buka dashboard NIDS -> menu "
            "<b>Notifikasi Telegram</b> -> klik tombol <b>Hubungkan Telegram</b>."
        )
        return

    # Only handle /start link_<token>
    if not text.startswith("/start link_"):
        return

    link_token = text.removeprefix("/start link_").strip()
    if not link_token:
        return

    logger.info("[TelegramListener] Received /start link_%s from chat_id=%s", link_token, chat_id)

    linked_name = sender_name
    with app_ctx:
        from models import db, User
        user = User.query.filter_by(telegram_link_token=link_token).first()
        if not user:
            logger.warning("[TelegramListener] No user found for link_token=%s", link_token)
            _send_reply(
                bot_token,
                chat_id,
                "Token penghubung tidak valid atau sudah kedaluwarsa. "
                "Silakan klik ulang <b>Hubungkan Telegram</b> di dashboard NIDS."
            )
            return

        user.telegram_chat_id = str(chat_id)
        user.telegram_enabled = True
        user.telegram_link_token = None  # consume token (one-time use)
        linked_name = user.full_name or user.username or sender_name
        db.session.commit()
        logger.info("[TelegramListener] Linked user_id=%s -> chat_id=%s", user.id, chat_id)

    _send_welcome(bot_token, chat_id, linked_name)


def _listener_loop(bot_token: str, get_app_ctx) -> None:
    """Main polling loop — runs in a daemon thread."""
    global _offset
    logger.info("[TelegramListener] Started polling loop.")
    while not _stop_event.is_set():
        updates = _get_updates(bot_token, _offset)
        for upd in updates:
            try:
                _process_update(upd, bot_token, get_app_ctx())
            except Exception as exc:
                logger.exception("[TelegramListener] Error processing update: %s", exc)
        if not updates:
            time.sleep(1)
    logger.info("[TelegramListener] Polling loop stopped.")


def start(app) -> None:
    """
    Jalankan background listener thread.
    Panggil sekali dari app.py setelah app context siap.
    """
    global _listener_thread
    bot_token = app.config.get("TELEGRAM_BOT_TOKEN", "")
    if not bot_token:
        logger.warning("[TelegramListener] TELEGRAM_BOT_TOKEN kosong — listener tidak diaktifkan.")
        return

    if _listener_thread and _listener_thread.is_alive():
        logger.info("[TelegramListener] Already running.")
        return

    _stop_event.clear()

    def get_ctx():
        return app.app_context()

    _listener_thread = threading.Thread(
        target=_listener_loop,
        args=(bot_token, get_ctx),
        daemon=True,
        name="TelegramListener",
    )
    _listener_thread.start()
    logger.info("[TelegramListener] Thread started (bot: @%s)", app.config.get("TELEGRAM_BOT_USERNAME", "?"))


def stop() -> None:
    """Hentikan listener thread dengan graceful."""
    _stop_event.set()


def generate_link_token() -> str:
    """Generate token unik 32-char untuk deep-link URL."""
    return secrets.token_urlsafe(24)
