"""
Cryptographic URL ID Obfuscation for Verix Website IDs.

Mengubah ID integer urut database (mis. /dashboard/9) menjadi token URL-safe
yang ditandatangani HMAC-SHA256 berbasis SECRET_KEY (mis. /dashboard/vx_xxxxxxxxxxxxxx)
agar angka ID asli tidak dapat ditebak atau di-enumerate (anti-IDOR enumeration).
"""

import base64
import hashlib
import hmac
import secrets
import struct
from werkzeug.routing import BaseConverter, ValidationError

from config import Config

_PREFIX = "vx_"


def _get_key_bytes() -> bytes:
    secret = (Config.SECRET_KEY or "verix-default-fallback-key").encode("utf-8")
    return hashlib.sha256(secret).digest()


def encode_site_id(site_id: int) -> str:
    """Enkode integer website_id (> 0) menjadi token deterministik 15 karakter vx_<12 chars>."""
    val = int(site_id)
    if val <= 0 or val > 0xFFFFFFFF:
        raise ValueError("Invalid website_id")
    key = _get_key_bytes()
    raw = struct.pack(">I", val)
    mask = hmac.new(key, b"verix-site-mask-v1", hashlib.sha256).digest()[:4]
    masked = bytes(a ^ b for a, b in zip(raw, mask))
    # 4 byte masked ID + 5 byte HMAC = 9 byte (72 bit = tepat 12 karakter base64url tanpa padding)
    sig = hmac.new(key, b"verix-site-sig-v1:" + raw, hashlib.sha256).digest()[:5]
    b64 = base64.urlsafe_b64encode(masked + sig).decode("ascii")
    return f"{_PREFIX}{b64}"


def decode_site_id(token: str):
    """Dekode & verifikasi token vx_<12 chars> kembali ke int website_id. Kembalikan None jika tidak valid."""
    if not isinstance(token, str) or not token.startswith(_PREFIX):
        return None
    body = token[len(_PREFIX):]
    if len(body) != 12:
        return None
    try:
        blob = base64.urlsafe_b64decode(body.encode("ascii"))
    except Exception:
        return None
    if len(blob) != 9:
        return None
    masked, sig = blob[:4], blob[4:]
    key = _get_key_bytes()
    mask = hmac.new(key, b"verix-site-mask-v1", hashlib.sha256).digest()[:4]
    raw = bytes(a ^ b for a, b in zip(masked, mask))
    expected_sig = hmac.new(key, b"verix-site-sig-v1:" + raw, hashlib.sha256).digest()[:5]
    if not secrets.compare_digest(sig, expected_sig):
        return None
    val = struct.unpack(">I", raw)[0]
    if val <= 0 or encode_site_id(val) != token:
        return None
    return val


class SiteIdConverter(BaseConverter):
    """Werkzeug/Flask URL converter: menerima hanya token vx_..., menolak angka mentah (404)."""
    regex = r"vx_[A-Za-z0-9_-]{12}"

    def to_python(self, value: str) -> int:
        decoded = decode_site_id(value)
        if decoded is None:
            raise ValidationError()
        return decoded

    def to_url(self, value) -> str:
        if isinstance(value, str) and decode_site_id(value) is not None:
            return value
        return encode_site_id(int(value))
