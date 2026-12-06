# Verix — Multi-Tier XGBoost NIDS & Web Application Firewall

**Kelompok 10 | AI for Security**  
Live Demo: [https://verix.my.id](https://verix.my.id)

---

## Ringkasan Platform

**Verix** adalah platform keamanan web terpadu berbasis Python Flask yang menggabungkan **Network Intrusion Detection System (NIDS)** dan **Web Application Firewall (WAF)** menggunakan arsitektur **Multi-Tier Pure XGBoost**. Platform ini memantau, mendeteksi, dan memblokir serangan siber secara *real-time* sekaligus menyediakan **AI Security Copilot** dan **Notifikasi 1-Klik Telegram**.

---

## Fitur Utama

### 1. Pertahanan Berlapis (*Multi-Tier Detection & WAF*)
- **Gateway Layer 1 (Rate Limiter & DDoS):** Pemantauan *sliding-window* per IP dengan pemblokiran otomatis **HTTP 429**.
- **Gateway Layer 2 (TF-IDF XGBoost Payload Classifier):** Inspeksi URL, query string, dan request body untuk memblokir **SQL Injection**, **XSS**, serta **LDAP & XPath Injection** dengan **HTTP 403**.
- **Network Flow NIDS (CIC-IDS2017 XGBoost + Live Sniffer):** Klasifikasi flow jaringan 14 fitur untuk mendeteksi **DDoS**, **DoS Slowloris / Hulk**, **PortScan**, dan **Brute Force**.
- **2 Mode Integrasi Fleksibel:**
  - **Reverse Proxy WAF Gateway** (`/gateway/<website_id>/`) — tanpa ubah kode aplikasi target.
  - **PHP Security Agent** (`connectors/nids_agent.php`) — cukup 1 baris `require_once` dengan inspeksi langsung.

### 2. Kode Warna Serangan Siber Standar
| Jenis Serangan | Kode Warna | Lapisan Deteksi |
| :--- | :--- | :--- |
| **DDoS** | `#DC2626` (Merah Crimson) | Gateway L1 · Rate Limiter + XGBoost Flow |
| **DoS Slowloris / Hulk** | `#EA580C` (Oranye) | Network L4 · CIC-IDS2017 XGBoost |
| **SQL Injection** | `#7C3AED` (Ungu Royal) | Gateway L2 · TF-IDF XGBoost WAF |
| **Cross-Site Scripting (XSS)** | `#D97706` (Amber) | Gateway L2 · TF-IDF XGBoost WAF |
| **LDAP & XPath Injection** | `#DB2777` (Magenta) | Gateway L2 · Custom L7 Classifier |
| **PortScan** | `#0284C7` (Biru Toska) | Network L4 · CIC-IDS2017 XGBoost |
| **Brute Force** | `#4338CA` (Indigo) | Self-Defense + L4 XGBoost |
| **Normal / Aman / Diblokir** | `#059669` (Hijau Emerald) | Status Terproteksi |

### 3. Keamanan Autentikasi & Aplikasi
- **Google OAuth 2.0** (*Masuk / Daftar dengan Google*) dengan validasi CSRF `state` dan `email_verified`.
- **Google reCAPTCHA v2** pada halaman Login, Registrasi, dan Kontak.
- **Kebijakan Password Kuat:** Minimal 8 karakter wajib kombinasi huruf besar (`A–Z`), huruf kecil (`a–z`), angka (`0–9`), dan simbol (`!@#$%...`).
- **Isolasi Portal & Multi-Tenant RBAC:** Portal login pengguna biasa (`/login`) terpisah penuh dari portal Superadmin (`/superadmin/login`), dengan verifikasi kepemilikan ketat pada setiap endpoint API.
- **Proteksi Anti-SSRF (*Defense-in-Depth*):** Memblokir pendaftaran maupun proxy ke IP lokal/privat/loopback/metadata cloud (`127.0.0.1`, `169.254.169.254`, `10.x`, `192.168.x`, `::1`, DNS rebinding, dan self-proxy loop).

### 4. Operasional SOC & Antarmuka Modern
- **Tema Deep Forest Emerald & Light Sage Surface** dengan dukungan **Bilingual (`ID | EN`)** penuh di seluruh halaman publik (`/` Beranda + FAQ, `/about`, `/contact`, Auth) maupun Dashboard Analis & Superadmin.
- **AI Security Copilot:** Bedah insiden kontekstual per alert beserta rekomendasi mitigasi & patch.
- **Telegram Bot 1-Klik:** Notifikasi serangan real-time dengan tombol cepat (*Tandai Ditangani* / *False Positive*).
- **Superadmin Governance Console:** Manajemen user & kuota website, audit log lintas tenant, unggah dataset CSV, serta fitur *Retrain* model XGBoost.

---

## Stack Teknologi

| Komponen | Teknologi |
| :--- | :--- |
| **Backend** | Python 3, Flask 3, Flask-Login, Gunicorn (`--workers 1 --threads 8`), Werkzeug `ProxyFix` |
| **Database** | PostgreSQL (**Supabase Pooler** dengan SSL & SQLAlchemy `pool_pre_ping`) |
| **Machine Learning** | XGBoost Classifier (CIC-IDS2017 Flow & Character TF-IDF L7 Payload), scikit-learn, pandas |
| **Web Server & Tunnel** | Hardened Nginx + Cloudflare Tunnel (`cloudflared`) |
| **Autentikasi & Bot** | Google OAuth 2.0, Google reCAPTCHA v2, Telegram Bot API |
| **AI Copilot** | Gemini LLM / Rule-based Security Assistant |

---

## Struktur Direktori

```text
Project NIDS/
├── app.py                        # Entry point utama Flask, WAF Gateway, Anti-SSRF, Auth & API
├── config.py                     # Konfigurasi environment, DB Pooler, OAuth & reCAPTCHA
├── models.py                     # Skema SQLAlchemy (User, Website, Alert, LogEntry, Audit, dll.)
├── requirements.txt              # Dependensi Python + Gunicorn
├── deploy.sh                     # Script setup server VPS Ubuntu 24.04 (Nginx + Gunicorn + Cloudflare Tunnel)
├── update-deploy.sh.example      # Template script sinkronisasi rsync dari lokal ke VPS
├── .env.example                  # Template variabel environment (tanpa kredensial asli)
├── routes/
│   └── superadmin.py             # Blueprint portal Superadmin terisolasi
├── detectors/
│   ├── ddos_detector.py          # Detektor DDoS sliding-window
│   ├── web_attack_detector.py    # Detektor L7 TF-IDF XGBoost (SQLi, XSS, LDAP/XPath)
│   ├── cicids_flow_detector.py   # Detektor flow L4 CIC-IDS2017 XGBoost
│   └── train_text_model.py       # Script pelatihan ulang model teks
├── services/
│   ├── live_sniffer.py           # Live packet & flow aggregator
│   ├── self_defense.py           # Proteksi brute-force & self-defense platform
│   ├── telegram_service.py       # Pengirim notifikasi Telegram Bot
│   ├── telegram_listener.py      # Listener tombol 1-klik Telegram
│   ├── mitigation_guide.py       # Panduan mitigasi & generator aturan keamanan
│   └── assistant_service.py      # AI Security Copilot
├── connectors/
│   ├── nids_agent.php            # PHP Security Agent ringan
│   └── wordpress/                # Plugin konektor WordPress
├── templates/                    # Template Jinja2 (Landing, About, Contact, Auth, Dashboard, Superadmin)
├── static/                       # CSS tema Verix Emerald, JS, dan aset visual
└── data/                         # Model ML (.pkl) & direktori runtime
```

---

## Instalasi Lokal

1. **Salin template environment:**
   ```bash
   cp .env.example .env
   ```
   Isi `DATABASE_URL` (Supabase / PostgreSQL lokal), `SECRET_KEY`, serta kunci opsional Google OAuth, reCAPTCHA v2, Gemini API, dan Telegram Bot. *(Untuk uji website target `localhost` di laptop saja, tambahkan `ALLOW_PRIVATE_TARGETS=1` di `.env` lokal.)*

2. **Buat virtualenv dan instal dependensi:**
   ```bash
   python -m venv venv
   source venv/bin/activate   # Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Jalankan aplikasi:**
   ```bash
   python app.py
   ```
   Buka `http://localhost:5000`.

---

## Deployment ke VPS Ubuntu 24.04 (Nginx + Gunicorn + Cloudflare Tunnel)

1. Salin `update-deploy.sh.example` menjadi `update-deploy.sh` *(file ini diabaikan oleh `.gitignore` agar IP/port SSH Anda tidak bocor ke GitHub)* lalu isi `VPS_HOST`, `VPS_PORT`, dan `DOMAIN`.
2. Jalankan deploy awal:
   ```bash
   ./update-deploy.sh
   ```
   Script akan menyinkronkan kode via `rsync`, menyiapkan Swap 2 GB, virtualenv, `systemd` Gunicorn (`--workers 1 --threads 8`), Hardened Nginx, dan **Cloudflare Tunnel** interaktif.
3. Untuk update perubahan kode berikutnya:
   ```bash
   ./update-deploy.sh --quick
   ```
4. Pastikan domain produksi ditambahkan pada **Google Cloud Console (Authorized Redirect URI: `https://<domain>/auth/google/callback`)** dan **Google reCAPTCHA Admin (Domains)**.
