#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Verix NIDS & WAF — VPS Production Deploy Script (Ubuntu 24.04 LTS)
# Stack: Gunicorn (1w x 8t) + Hardened Nginx + Cloudflare Tunnel (verix.my.id)
# Database: Supabase PostgreSQL (dikonfigurasi lewat .env)
# ==============================================================================

APP_NAME="verix-nids"
APP_DIR="/opt/verix-nids"
LOG_DIR="/var/log/verix-nids"
DOMAIN="${DOMAIN:-verix.my.id}"
TUNNEL_NAME="${TUNNEL_NAME:-verix-nids}"
GUNICORN_PORT="5000"
NGINX_PORT="80"

export DEBIAN_FRONTEND=noninteractive

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   Verix NIDS & WAF — Setup Server VPS ($DOMAIN)   ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Script deploy.sh harus dijalankan sebagai root."
    exit 1
fi

cd "$APP_DIR"

# ── 1. Swapfile 2 GB (Pengaman RAM pada VPS 2 GB saat pip / CSV / XGBoost) ───
if ! swapon --show | grep -q '/swapfile'; then
    echo "[1/8] Membuat Swapfile 2 GB..."
    if [ ! -f /swapfile ]; then
        fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
        chmod 600 /swapfile
        mkswap /swapfile >/dev/null
    fi
    swapon /swapfile
    grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    sysctl -w vm.swappiness=20 >/dev/null 2>&1 || true
    echo "      [OK] Swap 2 GB aktif."
else
    echo "[1/8] Swap sudah aktif — dilewati."
fi

# ── 2. Paket Sistem Ubuntu 24.04 ─────────────────────────────────────────────
NEED_APT=0
for bin in python3 nginx curl rsync gpg; do
    command -v "$bin" >/dev/null 2>&1 || NEED_APT=1
done
dpkg -s python3-venv libpq-dev >/dev/null 2>&1 || NEED_APT=1

if [ "$NEED_APT" -eq 1 ]; then
    echo "[2/8] Menginstal paket sistem (Python3, Nginx, libpq-dev, curl, rsync)..."
    apt-get update -qq
    apt-get install -y -qq \
        python3 python3-venv python3-pip python3-dev \
        nginx curl rsync ca-certificates gnupg libpq-dev gcc
    echo "      [OK] Paket sistem terinstal."
else
    echo "[2/8] Paket sistem sudah lengkap — dilewati."
fi

# ── 3. Direktori Runtime & Keamanan .env ─────────────────────────────────────
echo "[3/8] Menyiapkan direktori runtime & izin file..."
mkdir -p "$APP_DIR/data/uploads" "$APP_DIR/data/superadmin_datasets" "$LOG_DIR"
if [ -f "$APP_DIR/.env" ]; then
    chmod 600 "$APP_DIR/.env"
else
    echo "[WARN] File $APP_DIR/.env tidak ditemukan! Pastikan .env sudah tersinkron dari lokal."
fi

# ── 4. Python Virtualenv & Dependensi ────────────────────────────────────────
echo "[4/8] Menyiapkan Python Virtualenv & dependensi..."
if [ ! -x "$APP_DIR/venv/bin/python" ]; then
    python3 -m venv "$APP_DIR/venv"
    "$APP_DIR/venv/bin/pip" install --upgrade pip wheel >/dev/null
fi

REQ_HASH="$(sha256sum "$APP_DIR/requirements.txt" | awk '{print $1}')"
OLD_HASH=""
[ -f "$APP_DIR/venv/.req.sha256" ] && OLD_HASH="$(cat "$APP_DIR/venv/.req.sha256")"

if [ "$REQ_HASH" != "$OLD_HASH" ] || [ ! -x "$APP_DIR/venv/bin/gunicorn" ]; then
    echo "      Menginstal/memperbarui paket Python dari requirements.txt (tunggu 1-2 menit)..."
    "$APP_DIR/venv/bin/pip" install --no-cache-dir -r "$APP_DIR/requirements.txt" gunicorn
    echo "$REQ_HASH" > "$APP_DIR/venv/.req.sha256"
    echo "      [OK] Dependensi Python terinstal."
else
    echo "      [OK] requirements.txt tidak berubah — pip install dilewati."
fi

# Verifikasi koneksi database Supabase dari .env
echo "      Memeriksa koneksi database & skema..."
"$APP_DIR/venv/bin/python" -c "
import app as m
with m.app.app_context():
    m.db.create_all()
    print('      [OK] Koneksi database Supabase terverifikasi.')
"

# ── 5. Systemd Service (Gunicorn: 1 Worker x 8 Threads) ──────────────────────
# CATATAN: Wajib --workers 1 agar LiveSniffer, Telegram Bot polling, & DDoS
# sliding-window berada dalam 1 memori proses yang konsisten & hemat RAM (~310MB).
echo "[5/8] Mengonfigurasi systemd service ($APP_NAME.service)..."
cat > "/etc/systemd/system/${APP_NAME}.service" <<EOF
[Unit]
Description=Verix NIDS & WAF Security Platform (Gunicorn)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${APP_DIR}
EnvironmentFile=-${APP_DIR}/.env
Environment="FLASK_DEBUG=0"
Environment="VERIX_START_TELEGRAM=1"
Environment="PYTHONUNBUFFERED=1"
ExecStart=${APP_DIR}/venv/bin/gunicorn \\
    --workers 1 \\
    --threads 8 \\
    --timeout 180 \\
    --graceful-timeout 30 \\
    --keep-alive 5 \\
    --bind 127.0.0.1:${GUNICORN_PORT} \\
    --access-logfile ${LOG_DIR}/access.log \\
    --error-logfile ${LOG_DIR}/error.log \\
    app:app
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${APP_NAME}.service" >/dev/null 2>&1
systemctl restart "${APP_NAME}.service"
sleep 2
systemctl is-active --quiet "${APP_NAME}.service" && echo "      [OK] Service ${APP_NAME} berjalan."

# ── 6. Konfigurasi Hardened Nginx Reverse Proxy ──────────────────────────────
echo "[6/8] Mengonfigurasi Nginx dengan hardening keamanan..."

cat > /etc/nginx/conf.d/verix-security.conf <<'EOF'
# Sembunyikan versi Nginx
server_tokens off;

# Deteksi skema HTTPS asli dari Cloudflare Tunnel / Proxy
map $http_x_forwarded_proto $verix_proto {
    default $scheme;
    https   https;
}

# Deteksi IP pengunjung asli (prioritas header Cloudflare)
map $http_cf_connecting_ip $verix_client_ip {
    ""      $remote_addr;
    default $http_cf_connecting_ip;
}
EOF

cat > "/etc/nginx/sites-available/${APP_NAME}" <<EOF
server {
    listen 127.0.0.1:${NGINX_PORT};
    listen [::1]:${NGINX_PORT};
    listen ${NGINX_PORT};
    server_name ${DOMAIN} www.${DOMAIN} _;

    # Batas ukuran upload (mendukung upload CSV CIC-IDS2017 s.d. 200MB)
    client_max_body_size 210M;
    client_body_timeout 120s;
    client_header_timeout 30s;

    # Security Headers
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    # Blokir akses langsung ke file sensitif / tersembunyi
    location ~ /\.(?!well-known) {
        deny all;
        access_log off;
        log_not_found off;
    }
    location ~* \.(env|pkl|db|sqlite|sqlite3|sh|bak|tmp|log)$ {
        deny all;
        return 404;
    }

    # Static assets dilayani langsung oleh Nginx (lebih cepat & ringan)
    location /static/ {
        alias ${APP_DIR}/static/;
        expires 7d;
        add_header Cache-Control "public, max-age=604800";
        access_log off;
    }

    # WAF Gateway & API: matikan buffering agar respons real-time lancar
    location ~ ^/(gateway|api)/ {
        proxy_pass http://127.0.0.1:${GUNICORN_PORT};
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 180s;
        proxy_connect_timeout 30s;
        proxy_send_timeout 180s;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$verix_client_ip;
        proxy_set_header X-Forwarded-For \$verix_client_ip;
        proxy_set_header X-Forwarded-Proto \$verix_proto;
        proxy_set_header X-Forwarded-Host \$host;
    }

    # Aplikasi Utama Verix
    location / {
        proxy_pass http://127.0.0.1:${GUNICORN_PORT};
        proxy_http_version 1.1;
        proxy_read_timeout 180s;
        proxy_connect_timeout 30s;
        proxy_send_timeout 180s;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$verix_client_ip;
        proxy_set_header X-Forwarded-For \$verix_client_ip;
        proxy_set_header X-Forwarded-Proto \$verix_proto;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header Connection "";
    }
}
EOF

rm -f /etc/nginx/sites-enabled/default
ln -sf "/etc/nginx/sites-available/${APP_NAME}" "/etc/nginx/sites-enabled/${APP_NAME}"
nginx -t
systemctl enable nginx >/dev/null 2>&1
systemctl restart nginx
echo "      [OK] Nginx aktif dengan konfigurasi keamanan."

# ── 7. Instalasi & Setup Cloudflare Tunnel (verix.my.id) ─────────────────────
echo "[7/8] Menyiapkan Cloudflare Tunnel untuk ${DOMAIN}..."

if ! command -v cloudflared >/dev/null 2>&1; then
    echo "      Menginstal cloudflared dari repositori resmi Cloudflare..."
    mkdir -p --mode=0755 /usr/share/keyrings
    curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
    echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
        > /etc/apt/sources.list.d/cloudflared.list
    apt-get update -qq
    apt-get install -y -qq cloudflared
    echo "      [OK] cloudflared terinstal."
else
    echo "      [OK] cloudflared sudah terinstal."
fi

# Autentikasi interaktif Cloudflare Tunnel (menampilkan URL agar user bisa copy ke browser)
if [ ! -f /root/.cloudflared/cert.pem ]; then
    echo ""
    echo "╔══════════════════════════════════════════════════════════════════════╗"
    echo "║  AUTENTIKASI CLOUDFLARE TUNNEL DIPERLUKAN                            ║"
    echo "║  1. Salin URL https://dash.cloudflare.com/... yang muncul di bawah   ║"
    echo "║  2. Buka di browser Anda, login Cloudflare, lalu pilih: ${DOMAIN}  ║"
    echo "║  3. Klik 'Authorize' — script ini akan lanjut otomatis!              ║"
    echo "╚══════════════════════════════════════════════════════════════════════╝"
    echo ""
    cloudflared tunnel login
    echo ""
    echo "      [OK] Autentikasi Cloudflare berhasil (/root/.cloudflared/cert.pem tersimpan)."
else
    echo "      [OK] Sertifikat Cloudflare Tunnel sudah ada (/root/.cloudflared/cert.pem)."
fi

# Fungsi bantu membaca TUNNEL_ID (tahan terhadap format deleted_at "0001-01-01T00:00:00Z" di cloudflared terbaru)
get_tunnel_id() {
    local tid=""
    tid="$(cloudflared tunnel list --output json 2>/dev/null | "$APP_DIR/venv/bin/python" -c "
import sys, json
try:
    data = json.load(sys.stdin) or []
    for t in data:
        del_at = str(t.get('deleted_at') or '')
        is_active = (del_at == '' or del_at.startswith('0001-'))
        if t.get('name') == '${TUNNEL_NAME}' and is_active:
            print(t.get('id', ''))
            break
except Exception:
    pass
" || true)"
    if [ -z "$tid" ]; then
        tid="$(cloudflared tunnel list 2>/dev/null | awk -v n="${TUNNEL_NAME}" '$2 == n {print $1; exit}' || true)"
    fi
    if [ -z "$tid" ]; then
        tid="$(ls -1t /root/.cloudflared/*.json 2>/dev/null | head -n 1 | xargs -r basename -s .json || true)"
    fi
    echo "$tid"
}

# Buat tunnel (atau gunakan ulang tunnel yang sudah ada)
TUNNEL_ID="$(get_tunnel_id)"

if [ -z "$TUNNEL_ID" ]; then
    echo "      Membuat Cloudflare Tunnel baru: ${TUNNEL_NAME}..."
    CREATE_OUT="$(cloudflared tunnel create "${TUNNEL_NAME}" 2>&1)"
    echo "$CREATE_OUT"
    TUNNEL_ID="$(echo "$CREATE_OUT" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n 1 || true)"
    [ -z "$TUNNEL_ID" ] && TUNNEL_ID="$(get_tunnel_id)"
fi

if [ -z "$TUNNEL_ID" ]; then
    echo "[ERROR] Gagal mendapatkan TUNNEL_ID untuk ${TUNNEL_NAME}."
    exit 1
fi
echo "      [OK] Tunnel ID: ${TUNNEL_ID}"

CRED_FILE="/root/.cloudflared/${TUNNEL_ID}.json"
if [ ! -f "$CRED_FILE" ]; then
    echo "[ERROR] File kredensial tunnel tidak ditemukan: ${CRED_FILE}"
    echo "        Jika tunnel dibuat di mesin lain, hapus tunnel lama lalu jalankan ulang deploy.sh."
    exit 1
fi

# Daftarkan DNS CNAME di Cloudflare otomatis untuk apex & www
echo "      Mengarahkan DNS ${DOMAIN} & www.${DOMAIN} ke Cloudflare Tunnel..."
cloudflared tunnel route dns -f "${TUNNEL_NAME}" "${DOMAIN}" || true
cloudflared tunnel route dns -f "${TUNNEL_NAME}" "www.${DOMAIN}" || true

# Tulis konfigurasi /etc/cloudflared/config.yml
mkdir -p /etc/cloudflared
cp -f "$CRED_FILE" "/etc/cloudflared/${TUNNEL_ID}.json"
chmod 600 "/etc/cloudflared/${TUNNEL_ID}.json"

cat > /etc/cloudflared/config.yml <<EOF
tunnel: ${TUNNEL_ID}
credentials-file: /etc/cloudflared/${TUNNEL_ID}.json

ingress:
  - hostname: ${DOMAIN}
    service: http://127.0.0.1:${NGINX_PORT}
    originRequest:
      noTLSVerify: true
      connectTimeout: 30s
  - hostname: www.${DOMAIN}
    service: http://127.0.0.1:${NGINX_PORT}
    originRequest:
      noTLSVerify: true
      connectTimeout: 30s
  - service: http_status:404
EOF

# Instal & jalankan service systemd cloudflared
if [ ! -f /etc/systemd/system/cloudflared.service ]; then
    cloudflared service install >/dev/null 2>&1 || true
fi
systemctl daemon-reload
systemctl enable cloudflared >/dev/null 2>&1
systemctl restart cloudflared
sleep 2

# ── 8. Health Check Akhir ────────────────────────────────────────────────────
echo "[8/8] Memverifikasi kesehatan layanan..."
if curl -fsS -H "Host: ${DOMAIN}" -H "X-Forwarded-Proto: https" "http://127.0.0.1:${NGINX_PORT}/landing" >/dev/null; then
    echo "      [OK] Nginx -> Gunicorn -> Verix (/landing) merespons 200 OK!"
else
    echo "      [WARN] Health check lokal gagal. Cek log: journalctl -u ${APP_NAME} -n 40"
    exit 1
fi

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║   DEPLOY VERIX SELESAI & BERJALAN!                           ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║   Website Publik : https://${DOMAIN}                        ║"
echo "║   Login Analis   : https://${DOMAIN}/login                  ║"
echo "║   Superadmin     : https://${DOMAIN}/superadmin/login       ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║   Status Service :                                           ║"
printf "║     - verix-nids  : %-40s ║\n" "$(systemctl is-active ${APP_NAME})"
printf "║     - nginx       : %-40s ║\n" "$(systemctl is-active nginx)"
printf "║     - cloudflared : %-40s ║\n" "$(systemctl is-active cloudflared)"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
