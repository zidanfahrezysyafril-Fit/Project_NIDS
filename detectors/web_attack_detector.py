import re
import threading
import urllib.parse
import os
import joblib
import numpy as np

class WebAttackDetector:
    """
    Two-tier web attack detector:
    Tier 1: High-speed Regex Signature Pre-filter (Catches known SQLi & XSS variants)
    Tier 2: Character N-Gram & TF-IDF statistical scoring model powered by XGBoost to suppress false positives
    """
    
    SQLI_PATTERNS = [
        (r"(?i)\b(union\s+select|union\s+all\s+select)\b", "UNION SELECT Injection"),
        (r"(?i)(\'|\")\s*or\s*(\'|\")?[0-9a-z]+(\'|\")?\s*=\s*(\'|\")?[0-9a-z]+", "' OR '1'='1 Boolean Tautology"),
        (r"(?i)\b(or\s+1\s*=\s*1|and\s+1\s*=\s*1|or\s+true|and\s+true)\b", "Tautology 1=1 Injection"),
        (r"(?i)\b(select\s+.+\s+from\s+.+)\b", "SELECT FROM Query Exposure"),
        (r"(?i)\b(drop\s+table|drop\s+database|truncate\s+table)\b", "Destructive DROP/TRUNCATE Statement"),
        (r"(?i)\b(sleep\s*\([0-9]+\)|benchmark\s*\([0-9]+)\b", "Blind Time-Based Delay (SLEEP/BENCHMARK)"),
        (r"(?i)\b(information_schema|sysdatabases|sysobjects)\b", "Information Schema Metatable Probing"),
        (r"(?i)\b(exec\s*\(|execute\s*\(|xp_cmdshell)\b", "Command Execution Shell Injection"),
        (r"(?i)(\%27)|(\')|(\-\-)|(\%23)|(#)", "SQL Meta-character (Quotes / Comments)")
    ]
    
    XSS_PATTERNS = [
        (r"(?i)<script[\s\S]*?>[\s\S]*?<\/script>", "Standard <script> Tag Execution"),
        (r"(?i)<script[^>]*>", "Unclosed <script> Tag"),
        (r"(?i)javascript\s*:", "JavaScript URI Scheme (javascript:...)"),
        (r"(?i)(onerror\s*=|onload\s*=|onclick\s*=|onmouseover\s*=|onfocus\s*=)", "DOM Event Handler Injection"),
        (r"(?i)<img\s+[^>]*src\s*=\s*[\"']?[^>]*onerror\s*=", "<img onerror=...> Payload"),
        (r"(?i)<svg[\s\S]*?onload\s*=", "<svg onload=...> Vector"),
        (r"(?i)(alert\s*\(|confirm\s*\(|prompt\s*\(|document\.cookie|document\.location)", "Dangerous DOM API Call (alert/cookie)"),
        (r"(?i)<iframe[^>]*src\s*=", "Malicious <iframe> Insertion"),
        (r"(?i)<body[^>]*onload\s*=", "<body> Event Injection")
    ]
    
    def __init__(self, model_path=None):
        self._lock = threading.RLock()
        self.model_path = model_path
        self.model = None
        self.vectorizer = None
        self.classes = None
        self.label_encoder = None
        self.algorithm = "XGBoost"
        self.metrics = {}

        if model_path and os.path.exists(model_path):
            self.reload(model_path)

    def reload(self, model_path=None):
        """Muat ulang model (.pkl) secara aman & thread-safe di memori tanpa restart server."""
        target_path = model_path or self.model_path
        if not target_path or not os.path.exists(target_path):
            return False, f"File model tidak ditemukan: {target_path}"
        try:
            bundle = joblib.load(target_path)
            with self._lock:
                self.model_path = target_path
                self.model = bundle.get('model')
                self.vectorizer = bundle.get('vectorizer')
                raw_classes = bundle.get('classes')
                self.classes = [str(c) for c in raw_classes] if raw_classes is not None else None
                self.label_encoder = bundle.get('label_encoder')
                self.algorithm = bundle.get('algorithm', 'XGBoost')
                self.metrics = bundle.get('metrics') or {}
            return True, "Model Web Attack berhasil dimuat ulang."
        except Exception as e:
            print(f"Warning: Could not load trained ML model: {e}")
            return False, f"Gagal memuat model: {e}"

    def get_model_info(self):
        with self._lock:
            cls_list = list(self.classes) if self.classes else []
            if not cls_list and self.label_encoder is not None and hasattr(self.label_encoder, 'classes_'):
                cls_list = [str(c) for c in self.label_encoder.classes_]
            return {
                'loaded': self.model is not None and self.vectorizer is not None,
                'algorithm': self.algorithm,
                'classes': cls_list,
                'metrics': dict(self.metrics or {}),
                'model_path': self.model_path or '',
                'has_backup': bool(self.model_path and os.path.exists(self.model_path + '.bak')),
            }

    def inspect_request(self, uri, method="GET", post_body=""):
        """
        Inspects an HTTP request URI and optional body for malicious payloads.
        Returns:
            is_attack (bool)
            attack_type (str): 'SQL Injection', 'Cross-Site Scripting (XSS)', or 'BENIGN'
            pattern_detected (str): Name of matched signature
            confidence (float): 0.0 - 100.0%
            payload_sample (str): The suspicious fragment
        """
        if not uri:
            return False, 'BENIGN', '', 0.0, ''
            
        # URL-decode URI & POST body untuk menangkap payload ter-encode sekaligus menghilangkan artefak %40/%2B
        decoded_uri = urllib.parse.unquote_plus(uri)
        double_decoded = urllib.parse.unquote_plus(decoded_uri)

        # Saring field teknis CSRF (_token, csrf_token, _method) dari form-urlencoded POST body agar token acak 40-karakter tidak memicu false positive
        clean_post_for_ml = ''
        post_param_values = []
        decoded_post = urllib.parse.unquote_plus(post_body) if post_body else ''
        if post_body:
            stripped_body = post_body.strip()
            if '=' in stripped_body and not stripped_body.startswith(('{', '[', '<')):
                parsed_post = urllib.parse.parse_qs(stripped_body, keep_blank_values=False)
                safe_pairs = []
                for k, vals in parsed_post.items():
                    if k.lower() in ('_token', 'csrf_token', 'csrfmiddlewaretoken', 'authenticity_token', '_method'):
                        continue
                    for v in vals:
                        safe_pairs.append(f"{k}={v}")
                        if v and len(v) >= 3:
                            post_param_values.append(v)
                clean_post_for_ml = '&'.join(safe_pairs)
            else:
                clean_post_for_ml = decoded_post

        target_text = f"{decoded_uri} {double_decoded} {decoded_post}".strip()
        ml_target_text = f"{decoded_uri} {clean_post_for_ml}".strip()
        
        # 1. Check for SQL Injection Signatures
        for pattern, desc in self.SQLI_PATTERNS:
            match = re.search(pattern, target_text)
            if match:
                payload = match.group(0)[:120]
                confidence = self._compute_confidence(target_text, 'SQL Injection', match)
                # Suppress false positives on normal text containing dashes or harmless words
                if confidence >= 70.0:
                    if len(payload) <= 3:
                        start_idx = max(0, match.start() - 15)
                        end_idx = min(len(target_text), match.end() + 35)
                        payload = target_text[start_idx:end_idx].strip()
                    return True, 'SQL Injection', desc, confidence, payload
                    
        # 2. Check for XSS Signatures
        for pattern, desc in self.XSS_PATTERNS:
            match = re.search(pattern, target_text)
            if match:
                payload = match.group(0)[:120]
                confidence = self._compute_confidence(target_text, 'Cross-Site Scripting (XSS)', match)
                if confidence >= 70.0:
                    if len(payload) <= 4:
                        start_idx = max(0, match.start() - 10)
                        end_idx = min(len(target_text), match.end() + 35)
                        payload = target_text[start_idx:end_idx].strip()
                    return True, 'Cross-Site Scripting (XSS)', desc, confidence, payload

        # 3. Fallback: ML Vectorizer (XGBoost) if available (supports dynamic custom classes)
        with self._lock:
            ml_model = self.model
            ml_vec = self.vectorizer
            ml_le = self.label_encoder
            ml_classes = list(self.classes) if self.classes else None
            ml_algo = self.algorithm

        if ml_model and ml_vec:
            try:
                # Evaluasi teks bersih (tanpa token CSRF) + nilai parameter query/body
                candidates = [ml_target_text]
                if '?' in decoded_uri:
                    qs_part = decoded_uri.split('?', 1)[1]
                    if qs_part:
                        candidates.append(qs_part)
                    for vals in urllib.parse.parse_qs(qs_part, keep_blank_values=False).values():
                        for v in vals:
                            if v and len(v) >= 3:
                                candidates.append(v)
                if clean_post_for_ml and len(clean_post_for_ml) >= 3:
                    candidates.append(clean_post_for_ml)
                for pv in post_param_values:
                    candidates.append(pv)

                X_vec = ml_vec.transform(candidates)
                raw_preds = ml_model.predict(X_vec)
                probs_mat = ml_model.predict_proba(X_vec)

                best_hit = None
                for idx_c, raw_pred in enumerate(raw_preds):
                    cand_text = candidates[idx_c]
                    if ml_le is not None and isinstance(raw_pred, (int, np.integer)):
                        pred = str(ml_le.inverse_transform([raw_pred])[0])
                    elif ml_classes is not None and isinstance(raw_pred, (int, np.integer)) and raw_pred < len(ml_classes):
                        pred = str(ml_classes[raw_pred])
                    else:
                        pred = str(raw_pred)

                    pred_low = pred.lower()
                    if pred_low in ('benign', 'normal', 'safe', '0'):
                        continue

                    conf = float(np.max(probs_mat[idx_c]) * 100)
                    if 'xss' in pred_low:
                        has_xss_syntax = bool(re.search(r"(?i)(<[^>]+>|<[a-z]+|javascript:|on\w+\s*=|alert\(|document\.)", cand_text))
                        if not has_xss_syntax or conf < 85.0:
                            continue
                        hit = (True, pred, f"{ml_algo} Statistical Text Classifier", conf, cand_text[:100])
                    elif 'sql' in pred_low:
                        sanitized_for_sqli = re.sub(r"\b\w+'\w+\b", "", cand_text)
                        has_sqli_syntax = bool(re.search(
                            r"(?i)('\s*(?:or|and)\s*['0-9a-z]+|--|\#|\b(select|union|insert|update|delete|drop|sleep|benchmark)\b)",
                            sanitized_for_sqli
                        ))
                        if not has_sqli_syntax or conf < 85.0:
                            continue
                        hit = (True, pred, f"{ml_algo} Statistical Text Classifier", conf, cand_text[:100])
                    elif 'ldap' in pred_low or 'xpath' in pred_low:
                        # Validasi sintaks LDAP/XPath agar form login/CRUD normal tidak memicu false positive
                        has_ldap_xpath_syntax = bool(re.search(
                            r"(?i)(\)\s*\(|\(\s*[|&!]|\*\s*\)|=\s*\*|\*\s*=|\bobjectclass\b|\b(?:uid|cn|ou|dc|sn)\s*=|"
                            r"(?<!:)//[a-z_*@]|text\s*\(\)|node\s*\(\)|count\s*\(|string-length\s*\(|substring\s*\(|contains\s*\(|"
                            r"\[\s*@|'\s*\]|\|\s*//|'\s*(?:or|and)\s*['0-9a-z]+)",
                            cand_text
                        ))
                        if not has_ldap_xpath_syntax or conf < 75.0:
                            continue
                        hit = (True, pred, f"{ml_algo} Learned Custom Attack Class", conf, cand_text[:120].strip())
                    else:
                        # Kelas serangan kustom lainnya yang dipelajari dari dataset Superadmin
                        if conf < 70.0:
                            continue
                        sample = cand_text[:120].strip()
                        hit = (True, pred, f"{ml_algo} Learned Custom Attack Class", conf, sample)

                    if best_hit is None or hit[3] > best_hit[3]:
                        best_hit = hit

                if best_hit is not None:
                    return best_hit
            except Exception:
                pass
                
        return False, 'BENIGN', '', 0.0, ''

    def _compute_confidence(self, text, attack_type, match):
        """
        Dynamically adjusts confidence based on context length, repetition, and payload clarity.
        """
        matched_str = match.group(0)
        base_confidence = 88.0
        
        if attack_type == 'SQL Injection':
            if any(kw in matched_str.lower() for kw in ['union select', 'drop table', 'xp_cmdshell', 'or 1=1']):
                base_confidence = 98.5
            elif 'sleep(' in matched_str.lower() or 'benchmark(' in matched_str.lower():
                base_confidence = 96.0
            elif matched_str.lower() in ("'", "--", "#", "%27", "%23"):
                # Isolated quotes or hyphens require genuine SQL clauses to be dangerous,
                # not just common English conjunctions like 'and'/'or' which flag innocent words like O'Reilly.
                if re.search(r"(?i)\b(select\s+.+\s+from|insert\s+into|update\s+.+\s+set|delete\s+from|drop\s+table|where\s+[a-z0-9_]+\s*=|union\s+select)\b", text):
                    base_confidence = 90.0
                elif re.search(r"(?i)('\s*(?:or|and)\s*['0-9a-z]+|--\s*$|#\s*$)", text):
                    base_confidence = 85.0
                else:
                    base_confidence = 45.0 # Suppressed as benign punctuation/apostrophe (e.g., O'Reilly, don't, it's)
                    
        elif attack_type == 'Cross-Site Scripting (XSS)':
            if '<script>' in matched_str.lower() or 'alert(' in matched_str.lower() or 'onerror=' in matched_str.lower():
                base_confidence = 99.0
            elif 'javascript:' in matched_str.lower():
                base_confidence = 95.0
            else:
                base_confidence = 85.0
                
        return min(99.9, base_confidence)

# Singleton instance — load model dari root project atau data/
def _load_web_detector():
    try:
        from config import Config
        path = Config.WEB_ATTACK_MODEL_PATH
    except Exception:
        import os
        base = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        path = os.path.join(base, 'web_attack_model.pkl')
        if not os.path.exists(path):
            path = os.path.join(base, 'data', 'web_attack_model.pkl')
    return WebAttackDetector(model_path=path)

web_detector = _load_web_detector()
web_attack_detector = web_detector
