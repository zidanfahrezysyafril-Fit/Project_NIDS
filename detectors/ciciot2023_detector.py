"""
CIC-IoT-2023 Primary Network Intrusion Detector (Pure XGBoost).
Verix Tier 3 Network Flow Engine:
- 39 modern packet/flow statistical features (CIC-IoT-2023, Canadian Institute for Cybersecurity)
- 8 attack categories: Benign, BruteForce, DDoS, DoS, Mirai, Recon, Spoofing, Web-based
"""
import os
import threading
import joblib
import numpy as np

CICIOT2023_39_FEATURES = [
    'Header_Length', 'Protocol Type', 'Time_To_Live', 'Rate',
    'fin_flag_number', 'syn_flag_number', 'rst_flag_number', 'psh_flag_number',
    'ack_flag_number', 'ece_flag_number', 'cwr_flag_number',
    'ack_count', 'syn_count', 'fin_count', 'rst_count',
    'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP', 'SSH', 'IRC',
    'TCP', 'UDP', 'DHCP', 'ARP', 'ICMP', 'IGMP', 'IPv', 'LLC',
    'Tot sum', 'Min', 'Max', 'AVG', 'Std', 'Tot size', 'IAT', 'Number', 'Variance'
]

# Signature features that distinctly identify a CIC-IoT-2023 CSV schema
CICIOT2023_SIGNATURE_COLS = {
    'Header_Length', 'Protocol Type', 'Time_To_Live', 'Rate',
    'syn_flag_number', 'ack_flag_number', 'syn_count', 'ack_count',
    'Tot sum', 'Tot size', 'AVG', 'Std', 'IAT', 'Number', 'Variance'
}


class CICIoT2023Detector:
    def __init__(self, model_bundle_path=None):
        self._lock = threading.RLock()
        self.model_path = model_bundle_path
        self.xgb_model = None
        self.scaler = None
        self.label_encoder = None
        self.algorithm = "XGBoost (CIC-IoT-2023)"
        self.dataset = "CIC-IoT-2023"
        self.features = list(CICIOT2023_39_FEATURES)
        self.classes = [
            'Benign', 'BruteForce', 'DDoS', 'DoS', 'Mirai', 'Recon', 'Spoofing', 'Web-based'
        ]
        self.metrics = {}

        if model_bundle_path and os.path.exists(model_bundle_path):
            self.reload(model_bundle_path)

    def reload(self, model_bundle_path=None):
        """Thread-safe reload of ciciot2023_model.pkl bundle."""
        target_path = model_bundle_path or self.model_path
        if not target_path or not os.path.exists(target_path):
            return False, f"File model CIC-IoT-2023 tidak ditemukan: {target_path}"
        try:
            bundle = joblib.load(target_path)
            with self._lock:
                self.model_path = target_path
                self.xgb_model = bundle.get('xgb_model')
                self.scaler = bundle.get('scaler')
                self.label_encoder = bundle.get('label_encoder')
                if 'features' in bundle:
                    self.features = list(bundle.get('features'))
                if 'classes' in bundle:
                    self.classes = [str(c) for c in bundle.get('classes')]
                self.algorithm = bundle.get('algorithm', 'XGBoost (CIC-IoT-2023)')
                self.dataset = bundle.get('dataset', 'CIC-IoT-2023')
                self.metrics = bundle.get('metrics') or {}
            return True, "Model CIC-IoT-2023 berhasil dimuat."
        except Exception as e:
            print(f"[CICIoT2023Detector] Warning: {e}")
            return False, f"Gagal memuat model CIC-IoT-2023: {e}"

    def get_model_info(self):
        with self._lock:
            has_backup = bool(self.model_path and os.path.exists(self.model_path + '.bak'))
            return {
                'loaded': self.xgb_model is not None,
                'algorithm': self.algorithm,
                'dataset': self.dataset,
                'classes': [str(c) for c in (self.classes or [])],
                'features': list(self.features or []),
                'feature_count': len(self.features or []),
                'metrics': dict(self.metrics or {}),
                'model_path': self.model_path or '',
                'has_backup': has_backup,
            }

    @staticmethod
    def _safe_float(val, default=0.0):
        if val is None or val == '':
            return default
        try:
            f = float(val)
            if not np.isfinite(f):
                return default
            return f
        except (ValueError, TypeError):
            return default

    def matches_headers(self, headers):
        """Return (is_match, matched_count, total_expected) for CSV auto-routing."""
        if not headers:
            return False, 0, len(self.features)
        clean_set = {str(h).strip() for h in headers if h is not None}
        sig_hits = len(CICIOT2023_SIGNATURE_COLS.intersection(clean_set))
        feat_hits = sum(1 for f in self.features if f in clean_set)
        # Distinctly identify CIC-IoT-2023 when >= 5 signature columns & >= 8 features match
        return (sig_hits >= 5 and feat_hits >= 8), feat_hits, len(self.features)

    def build_live_flow_features(
        self,
        total_pkts=1.0,
        rate=1.0,
        pkt_mean=120.0,
        pkt_std=0.0,
        pkt_min=None,
        pkt_max=None,
        iat_sec=0.01,
        syn_count=0.0,
        ack_count=0.0,
        psh_count=0.0,
        fin_count=0.0,
        rst_count=0.0,
        dst_port=443,
        protocol='TCP',
        header_len=None,
        ttl=None,
    ):
        """
        Build a calibrated 39-feature CIC-IoT-2023 vector from live HTTP/packet flow metrics.
        Normalizes window aggregation size (`Number` = 10 for interactive flows, 100 for
        volumetric floods) and units (IAT in seconds, Header_Length 10-28B, TTL 64-93.5) to
        prevent domain-shift False Positives caused by CIC-IoT-2023's window-size distribution.
        """
        n_pkts = max(float(total_pkts), 1.0)
        rate_f = max(float(rate), 0.0)
        mean_f = max(float(pkt_mean), 40.0)
        std_f = max(float(pkt_std), 0.0)
        min_f = float(pkt_min) if pkt_min is not None else max(mean_f - std_f, 40.0)
        max_f = float(pkt_max) if pkt_max is not None else (mean_f + std_f)
        iat_f = max(float(iat_sec), 0.0)

        proto_u = str(protocol or 'TCP').upper()
        is_tcp = 1.0 if proto_u == 'TCP' else 0.0
        is_udp = 1.0 if proto_u == 'UDP' else 0.0
        is_icmp = 1.0 if proto_u == 'ICMP' else 0.0
        proto_num = 6.0 if is_tcp else (17.0 if is_udp else (1.0 if is_icmp else 6.0))

        port_i = int(dst_port or 0)
        syn_c = max(float(syn_count), 0.0)
        ack_c = max(float(ack_count), 0.0)
        psh_c = max(float(psh_count), 0.0)
        fin_c = max(float(fin_count), 0.0)
        rst_c = max(float(rst_count), 0.0)

        # Flag ratios within the observed flow
        fin_ratio = min(fin_c / n_pkts, 1.0)
        syn_ratio = min(syn_c / n_pkts, 1.0)
        rst_ratio = min(rst_c / n_pkts, 1.0)
        psh_ratio = min(psh_c / n_pkts, 1.0)
        ack_ratio = min(ack_c / n_pkts, 1.0)

        # CIC-IoT-2023 window normalization:
        # In the official CIC-IoT-2023 dataset, interactive flows use a 10-packet window
        # (Number=10) while volumetric floods use a 100-packet window (Number=100).
        is_volumetric_flood = (rate_f >= 50.0 and n_pkts >= 40.0) or (rate_f >= 200.0 and n_pkts >= 20.0)
        window_n = 100.0 if is_volumetric_flood else 10.0

        # Scale per-window flag counts proportionally to CIC-IoT-2023 window_n
        syn_win = round(syn_ratio * window_n, 2)
        ack_win = round(ack_ratio * window_n, 2)
        fin_win = round(fin_ratio * window_n, 2)
        rst_win = round(rst_ratio * window_n, 2)

        # Calibrated Header_Length, TTL, and normal TCP baseline matching CIC-IoT-2023 medians
        if header_len is None:
            if is_volumetric_flood:
                header_len = 15.0 if is_tcp else (8.0 if is_udp else 10.0)
            else:
                header_len = 28.0 if is_tcp else (8.0 if is_udp else 20.0)
        if ttl is None:
            ttl = 64.0 if is_volumetric_flood else 93.5

        if not is_volumetric_flood and is_tcp and ack_ratio >= syn_ratio:
            min_f = max(min_f, 66.0)

        return {
            'Header_Length': float(header_len),
            'Protocol Type': proto_num,
            'Time_To_Live': float(ttl),
            'Rate': rate_f,
            'fin_flag_number': fin_ratio,
            'syn_flag_number': syn_ratio,
            'rst_flag_number': rst_ratio,
            'psh_flag_number': psh_ratio,
            'ack_flag_number': ack_ratio,
            'ece_flag_number': 0.0,
            'cwr_flag_number': 0.0,
            'ack_count': ack_win,
            'syn_count': syn_win,
            'fin_count': fin_win,
            'rst_count': rst_win,
            'HTTP': 1.0 if port_i in (80, 5000, 8000, 8080) else 0.0,
            'HTTPS': 1.0 if port_i == 443 else 0.0,
            'DNS': 1.0 if port_i == 53 else 0.0,
            'Telnet': 1.0 if port_i == 23 else 0.0,
            'SMTP': 1.0 if port_i in (25, 465, 587) else 0.0,
            'SSH': 1.0 if port_i == 22 else 0.0,
            'IRC': 1.0 if port_i in (194, 6667) else 0.0,
            'TCP': is_tcp,
            'UDP': is_udp,
            'DHCP': 1.0 if port_i in (67, 68) else 0.0,
            'ARP': 0.0,
            'ICMP': is_icmp,
            'IGMP': 0.0,
            'IPv': 1.0,
            'LLC': 1.0,
            'Tot sum': mean_f * window_n,
            'Min': min_f,
            'Max': max_f,
            'AVG': mean_f,
            'Std': std_f,
            'Tot size': mean_f,
            'IAT': iat_f,
            'Number': window_n,
            'Variance': std_f * std_f,
        }

    def predict_batch(self, rows):
        """Vectorized batch inference for CIC-IoT-2023 rows."""
        if not rows:
            return []

        with self._lock:
            xgb_m = self.xgb_model
            scaler_m = self.scaler
            classes_m = list(self.classes) if self.classes else []
            le_m = self.label_encoder
            feats = list(self.features)

        if xgb_m is None:
            return [
                {'is_attack': False, 'primary_label': 'Benign', 'confidence': 0.0, 'algorithm': self.algorithm}
                for _ in rows
            ]

        n = len(rows)
        X = np.zeros((n, len(feats)), dtype=np.float64)
        for i, row in enumerate(rows):
            for j, feat in enumerate(feats):
                X[i, j] = self._safe_float(row.get(feat, 0.0))
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

        X_scaled = scaler_m.transform(X) if scaler_m is not None else X
        probs_all = xgb_m.predict_proba(X_scaled)
        pred_indices = np.argmax(probs_all, axis=1)
        max_probs = np.max(probs_all, axis=1) * 100.0

        results = []
        for i in range(n):
            p_idx = int(pred_indices[i])
            if le_m is not None:
                label = str(le_m.inverse_transform([p_idx])[0])
            elif p_idx < len(classes_m):
                label = str(classes_m[p_idx])
            else:
                label = str(p_idx)
            conf = round(float(max_probs[i]), 1)
            is_attack = label.lower() not in ('benign', 'benigntraffic', 'normal', '0')
            results.append({
                'is_attack': is_attack,
                'primary_label': label,
                'confidence': conf,
                'algorithm': self.algorithm,
            })
        return results

    def predict_flow(self, feature_dict):
        res = self.predict_batch([feature_dict])
        return res[0] if res else {'is_attack': False, 'primary_label': 'Benign', 'confidence': 0.0, 'algorithm': self.algorithm}


def _load_ciciot2023_detector():
    try:
        from config import Config
        path = Config.CICIOT2023_MODEL_PATH
    except Exception:
        base = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        path = os.path.join(base, 'ciciot2023_model.pkl')
        if not os.path.exists(path):
            path = os.path.join(base, 'data', 'ciciot2023_model.pkl')
    return CICIoT2023Detector(model_bundle_path=path)


ciciot2023_detector = _load_ciciot2023_detector()
