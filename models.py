import secrets
from datetime import datetime, date
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(120), default='')
    role = db.Column(db.String(20), default='analyst', nullable=False) # analyst, superadmin
    is_active_account = db.Column(db.Boolean, default=True, nullable=False)
    max_websites = db.Column(db.Integer, default=1, nullable=False)
    llm_daily_limit = db.Column(db.Integer, default=50, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Auto-resume feature: remember last viewed target website
    last_selected_target_id = db.Column(db.Integer, nullable=True)
    
    # Telegram Alert Configuration per User (Platform 1-Bot mode)
    telegram_bot_token = db.Column(db.String(150), default='')   # kept for superadmin compat
    telegram_chat_id = db.Column(db.String(100), default='')     # auto-filled by listener
    telegram_enabled = db.Column(db.Boolean, default=False)
    telegram_alert_level = db.Column(db.String(20), default='Kritis') # Kritis, Semua
    telegram_link_token = db.Column(db.String(64), nullable=True)  # deep-link token for 1-click connect
    
    # Rate limiting for Security Assistant Chatbot
    llm_questions_today = db.Column(db.Integer, default=0)
    llm_last_reset_date = db.Column(db.Date, default=date.today)
    
    # Relationships
    websites = db.relationship('Website', backref='owner', lazy=True, cascade='all, delete-orphan')
    chat_messages = db.relationship('ChatMessage', backref='user', lazy=True, cascade='all, delete-orphan')

    @property
    def is_active(self):
        return bool(self.is_active_account)

    @property
    def is_superadmin(self):
        return (self.role or '').lower() == 'superadmin'

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash((self.password_hash or '').strip(), password)

    def can_ask_llm(self, limit=None):
        effective_limit = limit if limit is not None else (self.llm_daily_limit or 50)
        today = date.today()
        if self.llm_last_reset_date != today:
            self.llm_questions_today = 0
            self.llm_last_reset_date = today
            db.session.commit()
        return self.llm_questions_today < effective_limit

    def record_llm_question(self):
        self.llm_questions_today += 1
        db.session.commit()


class Website(db.Model):
    __tablename__ = 'websites'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    target_url = db.Column(db.String(255), nullable=False)
    api_key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Status & Mode Proteksi ('unconfigured' = terkunci, 'worker' = Cloudflare Worker, 'gateway' = WAF Gateway, 'agent' = PHP Agent)
    status = db.Column(db.String(30), default='Menunggu Konektor') # Menunggu Konektor, Terhubung, Peringatan, Serangan Aktif, Nonaktif
    protection_mode = db.Column(db.String(30), default='unconfigured', nullable=False)
    is_suspended = db.Column(db.Boolean, default=False, nullable=False)
    monitoring_enabled = db.Column(db.Boolean, default=True, nullable=False)
    last_ping_at = db.Column(db.DateTime, nullable=True)
    
    # Configurable detection thresholds
    ddos_threshold_req = db.Column(db.Integer, default=100) # req count
    ddos_window_sec = db.Column(db.Integer, default=10)    # time window in seconds
    
    # Flow model settings (Destination port toggle)
    exclude_destination_port = db.Column(db.Boolean, default=True)
    
    # Counters
    total_requests_received = db.Column(db.Integer, default=0)
    total_alerts_count = db.Column(db.Integer, default=0)
    
    # Relationships
    alerts = db.relationship('Alert', backref='website', lazy=True, cascade='all, delete-orphan')
    log_entries = db.relationship('LogEntry', backref='website', lazy=True, cascade='all, delete-orphan')
    traffic_metrics = db.relationship('TrafficMetric', backref='website', lazy=True, cascade='all, delete-orphan')

    @property
    def url(self):
        return self.target_url

    @property
    def public_id(self):
        from utils.id_cipher import encode_site_id
        return encode_site_id(self.id)

    @property
    def is_active(self):
        return self.status == 'Terhubung'

    @property
    def is_protection_configured(self):
        return (self.protection_mode or 'unconfigured') in ('worker', 'gateway', 'agent')

    @property
    def is_gateway_unlocked(self):
        return (self.protection_mode or 'unconfigured') == 'gateway'

    @staticmethod
    def generate_api_key():
        return f"nids_live_{secrets.token_hex(20)}"


class Alert(db.Model):
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    website_id = db.Column(db.Integer, db.ForeignKey('websites.id', ondelete='CASCADE'), nullable=False, index=True)
    
    # Attack Type
    # DDoS, SQL Injection, Cross-Site Scripting (XSS), Brute Force, PortScan, Botnet, Flow Anomaly
    attack_type = db.Column(db.String(80), nullable=False, index=True)
    
    # Severity & Status
    # Severity: Kritis, Peringatan, Dipantau
    severity = db.Column(db.String(20), default='Peringatan', index=True)
    # Status: Terdeteksi, Perlu tindakan, Ditangani
    status = db.Column(db.String(30), default='Terdeteksi', index=True)
    
    # Technical Details
    source_ip = db.Column(db.String(50), nullable=False, index=True)
    target_endpoint = db.Column(db.String(255), default='/')
    payload_sample = db.Column(db.Text, default='')
    pattern_detected = db.Column(db.String(200), default='')
    confidence_score = db.Column(db.Float, default=95.0) # percentage 0-100%
    
    # Detector Source: 'Log Rate Limiter', 'Regex + Text ML', 'CIC-IoT-2023 Flow XGBoost', 'Upload Log Analisis'
    detector_source = db.Column(db.String(80), default='Regex + Text ML')
    
    # Checklist and Mitigation
    mitigation_checklist = db.Column(db.Text, default='[]') # JSON string of checklist items
    htaccess_rule = db.Column(db.Text, default='')
    notes = db.Column(db.Text, default='')
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    chat_messages = db.relationship('ChatMessage', backref='alert', lazy=True, cascade='all, delete-orphan')

    @property
    def detail(self):
        import urllib.parse
        if self.target_endpoint and self.target_endpoint not in ('/', ''):
            decoded = urllib.parse.unquote(self.target_endpoint)
            return decoded
        if self.payload_sample:
            return self.payload_sample
        return self.pattern_detected or 'Pola anomali'


class LogEntry(db.Model):
    __tablename__ = 'log_entries'
    
    id = db.Column(db.Integer, primary_key=True)
    website_id = db.Column(db.Integer, db.ForeignKey('websites.id', ondelete='CASCADE'), nullable=False, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey('alerts.id', ondelete='SET NULL'), nullable=True)
    
    ip_address = db.Column(db.String(50), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    http_method = db.Column(db.String(10), default='GET')
    request_uri = db.Column(db.Text, nullable=False)
    status_code = db.Column(db.Integer, default=200)
    bytes_sent = db.Column(db.Integer, default=0)
    referer = db.Column(db.Text, default='')
    user_agent = db.Column(db.Text, default='')
    
    is_suspicious = db.Column(db.Boolean, default=False, index=True)
    attack_label = db.Column(db.String(50), default='BENIGN')
    confidence = db.Column(db.Float, default=0.0)
    is_manual_upload = db.Column(db.Boolean, default=False)


class TrafficMetric(db.Model):
    __tablename__ = 'traffic_metrics'
    
    id = db.Column(db.Integer, primary_key=True)
    website_id = db.Column(db.Integer, db.ForeignKey('websites.id', ondelete='CASCADE'), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    request_count = db.Column(db.Integer, default=0)
    suspicious_count = db.Column(db.Integer, default=0)
    unique_ips = db.Column(db.Integer, default=0)
    current_rps = db.Column(db.Float, default=0.0)


class ChatMessage(db.Model):
    __tablename__ = 'chat_messages'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    website_id = db.Column(db.Integer, nullable=True, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey('alerts.id', ondelete='CASCADE'), nullable=True)
    
    # Session grouping — each "Chat Baru" gets a new UUID
    session_id = db.Column(db.String(36), nullable=True, index=True)
    session_title = db.Column(db.String(120), nullable=True)  # auto-generated from first user message

    role = db.Column(db.String(20), nullable=False) # user, assistant, system
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AdminAuditLog(db.Model):
    __tablename__ = 'admin_audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    actor_user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    actor_email = db.Column(db.String(120), default='')
    action = db.Column(db.String(80), nullable=False, index=True)
    target_type = db.Column(db.String(50), default='')
    target_id = db.Column(db.String(64), default='')
    details = db.Column(db.Text, default='')
    ip_address = db.Column(db.String(50), default='')
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class TrainingDataset(db.Model):
    """Dataset tambahan yang diunggah khusus Superadmin untuk melatih ulang AI NIDS."""
    __tablename__ = 'training_datasets'

    id = db.Column(db.Integer, primary_key=True)
    uploaded_by = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default='')
    model_type = db.Column(db.String(30), nullable=False, default='web_attack')  # 'web_attack' | 'ciciot2023' | 'custom_tabular'
    file_path = db.Column(db.String(500), nullable=False)
    original_name = db.Column(db.String(255), default='')
    payload_col = db.Column(db.String(120), default='payload')
    label_col = db.Column(db.String(120), default='attack_type')
    row_count = db.Column(db.Integer, default=0)
    class_distribution = db.Column(db.Text, default='{}')  # JSON {class_name: count}
    preview_rows = db.Column(db.Text, default='[]')        # JSON sample rows
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    status = db.Column(db.String(30), default='ready')     # ready | trained | error
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    uploader = db.relationship('User', foreign_keys=[uploaded_by], lazy=True)


class RetrainLog(db.Model):
    """Riwayat pelatihan ulang model AI beserta perbandingan akurasi before/after."""
    __tablename__ = 'retrain_logs'

    id = db.Column(db.Integer, primary_key=True)
    triggered_by = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    model_type = db.Column(db.String(30), nullable=False)  # 'web_attack' | 'ciciot2023' | 'custom_tabular'
    status = db.Column(db.String(20), nullable=False, default='running')  # running | success | failed | rolled_back
    datasets_used = db.Column(db.Text, default='[]')       # JSON list of dataset summaries
    total_rows = db.Column(db.Integer, default=0)
    classes_trained = db.Column(db.Text, default='[]')     # JSON list of class names
    acc_before = db.Column(db.Float, nullable=True)
    acc_after = db.Column(db.Float, nullable=True)
    f1_before = db.Column(db.Float, nullable=True)
    f1_after = db.Column(db.Float, nullable=True)
    duration_sec = db.Column(db.Float, nullable=True)
    message = db.Column(db.Text, default='')
    started_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    finished_at = db.Column(db.DateTime, nullable=True)

    actor = db.relationship('User', foreign_keys=[triggered_by], lazy=True)
