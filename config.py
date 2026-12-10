import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
# Muat variabel environment dari file .env (jika ada)
load_dotenv(os.path.join(BASE_DIR, '.env'))

def _find_model(filename):
    """Cari model file di root project dulu, lalu di subfolder data/."""
    root_path = os.path.join(BASE_DIR, filename)
    data_path = os.path.join(BASE_DIR, 'data', filename)
    if os.path.exists(root_path):
        return root_path
    if os.path.exists(data_path):
        return data_path
    return data_path  # default path (meski belum ada)

def _get_database_uri():
    """
    Menyusun koneksi database secara otomatis:
    1. Prioritas 1: DATABASE_URL eksplisit di .env
    2. Prioritas 2: Variabel DB_USER, DB_HOST (Format XAMPP MySQL/MariaDB dari .env)
    3. Prioritas 3: Fallback ke PostgreSQL lokal
    """
    if os.environ.get('DATABASE_URL'):
        return os.environ.get('DATABASE_URL')
    
    db_user = os.environ.get('DB_USER')
    if db_user:
        db_password = os.environ.get('DB_PASSWORD', '')
        db_host = os.environ.get('DB_HOST', '127.0.0.1')
        db_port = os.environ.get('DB_PORT', '3306')
        db_name = os.environ.get('DB_NAME', 'nids_monitor')
        auth = f"{db_user}:{db_password}" if db_password else db_user
        return f"mysql+pymysql://{auth}@{db_host}:{db_port}/{db_name}"
        
    return os.environ.get('POSTGRES_URL', 'postgresql+psycopg2://postgres:root@127.0.0.1:5432/nids_monitor')

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'nids-monitor-kelompok10-cybersecurity-secret-key-2026')
    SQLALCHEMY_DATABASE_URI = _get_database_uri()

    # Konfigurasi Database XAMPP (MySQL / MariaDB)
    DB_USER = os.environ.get('DB_USER', 'root')
    DB_PASSWORD = os.environ.get('DB_PASSWORD', '')
    DB_HOST = os.environ.get('DB_HOST', '127.0.0.1')
    DB_PORT = int(os.environ.get('DB_PORT', 3306))
    DB_NAME = os.environ.get('DB_NAME', 'nids_monitor')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # Pool resilien untuk PostgreSQL Cloud (Supabase Pooler) maupun lokal
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_pre_ping': True,
        'pool_recycle': 280,
        'pool_size': 5,
        'max_overflow': 10,
    }
    
    # Session config (30 days persistence)
    PERMANENT_SESSION_LIFETIME = timedelta(days=30)
    REMEMBER_COOKIE_DURATION = timedelta(days=30)
    REMEMBER_COOKIE_REFRESH_EACH_REQUEST = True
    
    # Upload folder for manual access logs
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'data', 'uploads')
    MAX_CONTENT_LENGTH = 200 * 1024 * 1024  # 200 MB max (untuk CSV CICIDS2017)

    # Model paths - dicari di root project dulu, lalu di data/
    CICIDS_MODEL_PATH = _find_model('cicids_flow_model.pkl')
    CICIOT2023_MODEL_PATH = _find_model('ciciot2023_model.pkl')
    WEB_ATTACK_MODEL_PATH = _find_model('web_attack_model.pkl')
    CUSTOM_TABULAR_MODEL_PATH = os.path.join(BASE_DIR, 'data', 'custom_tabular_models.pkl')
    
    # DDoS Default Thresholds
    DEFAULT_DDOS_THRESHOLD_REQ = 100  # requests
    DEFAULT_DDOS_WINDOW_SEC = 10      # seconds
    
    # Security Assistant LLM Config
    LLM_PROVIDER = os.environ.get('LLM_PROVIDER', 'mock') # mock, openai, gemini, etc.
    LLM_API_KEY = os.environ.get('LLM_API_KEY', '')
    LLM_MODEL = os.environ.get('LLM_MODEL', 'gemini-1.5-flash')
    LLM_DAILY_LIMIT_PER_USER = 50
    
    # Telegram Default Configuration (Platform 1-Bot)
    TELEGRAM_BOT_TOKEN = os.environ.get('TELEGRAM_BOT_TOKEN', '')
    TELEGRAM_BOT_USERNAME = os.environ.get('TELEGRAM_BOT_USERNAME', 'cyber_guard_id_bot')

    # Google OAuth 2.0 (Login dengan Google)
    GOOGLE_CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '').strip()
    GOOGLE_CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '').strip()
    GOOGLE_REDIRECT_URI = os.environ.get('GOOGLE_REDIRECT_URI', '').strip()

    # Google reCAPTCHA v2 (Checkbox "I'm not a robot")
    RECAPTCHA_SITE_KEY = os.environ.get('RECAPTCHA_SITE_KEY', '').strip()
    RECAPTCHA_SECRET_KEY = os.environ.get('RECAPTCHA_SECRET_KEY', '').strip()

    # Gmail SMTP untuk Verifikasi Email OTP Pendaftaran
    SMTP_HOST = os.environ.get('SMTP_HOST', 'smtp.gmail.com').strip()
    SMTP_PORT = int(os.environ.get('SMTP_PORT', 587))
    SMTP_USER = os.environ.get('SMTP_USER', 'zidanfahrezysyafril@gmail.com').strip()
    SMTP_PASSWORD = os.environ.get('SMTP_PASSWORD', '').strip()
    SMTP_SENDER_NAME = os.environ.get('SMTP_SENDER_NAME', 'Verix Developer').strip()

    # Keamanan Anti-SSRF untuk pendaftaran website publik (default: blokir IP lokal/privat/metadata)
    ALLOW_PRIVATE_TARGETS = os.environ.get('ALLOW_PRIVATE_TARGETS', '0').strip().lower() in ('1', 'true', 'yes')
    
os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, 'data'), exist_ok=True)
