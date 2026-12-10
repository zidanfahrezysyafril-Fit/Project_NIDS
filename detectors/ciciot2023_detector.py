"""
CIC-IoT-2023 Parallel Network Intrusion Detector (Pure XGBoost).
Runs alongside CICIDS2017 (Dual-Dataset Tier 3 Architecture) so Verix supports both:
- CICIDS2017 (14 CICFlowMeter vital features)
- CIC-IoT-2023 (39 modern flow/packet statistical features, 8 attack categories)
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
            return {
                'loaded': self.xgb_model is not None,
                'algorithm': self.algorithm,
                'dataset': self.dataset,
                'classes': [str(c) for c in (self.classes or [])],
                'features': list(self.features or []),
                'feature_count': len(self.features or []),
                'metrics': dict(self.metrics or {}),
                'model_path': self.model_path or '',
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

    def map_cicids_flow_to_ciciot(self, cicids_features, dst_port=443):
        """
        Bridge real-time FlowSession features into the 39-feature CIC-IoT-2023 vector
        so LiveTrafficSniffer can perform Dual-Dataset cross-validation (CICIDS2017 + CIC-IoT-2023).
        """
        g = lambda k, d=0.0: self._safe_float(cicids_features.get(k, d), d)
        fwd_pkts = g('Total Fwd Packets', 1.0)
        bwd_pkts = g('Total Backward Packets', 0.0)
        total_pkts = max(fwd_pkts + bwd_pkts, 1.0)
        pkt_mean = g('Packet Length Mean', 64.0)
        pkt_std = g('Packet Length Std', 0.0)
        rate = g('Flow Packets/s', 1.0)
        iat_us = g('Flow IAT Mean', 0.0)
        syn_c = g('SYN Flag Count', 0.0)
        ack_c = g('ACK Flag Count', 0.0)
        psh_c = g('PSH Flag Count', 0.0)

        return {
            'Header_Length': 54.0,
            'Protocol Type': 6.0,  # TCP
            'Time_To_Live': 64.0,
            'Rate': rate,
            'fin_flag_number': 0.0,
            'syn_flag_number': min(syn_c / total_pkts, 1.0),
            'rst_flag_number': 0.0,
            'psh_flag_number': min(psh_c / total_pkts, 1.0),
            'ack_flag_number': min(ack_c / total_pkts, 1.0),
            'ece_flag_number': 0.0,
            'cwr_flag_number': 0.0,
            'ack_count': ack_c,
            'syn_count': syn_c,
            'fin_count': 0.0,
            'rst_count': 0.0,
            'HTTP': 1.0 if int(dst_port) in (80, 5000, 8000, 8080) else 0.0,
            'HTTPS': 1.0 if int(dst_port) == 443 else 0.0,
            'DNS': 0.0,
            'Telnet': 0.0,
            'SMTP': 0.0,
            'SSH': 0.0,
            'IRC': 0.0,
            'TCP': 1.0,
            'UDP': 0.0,
            'DHCP': 0.0,
            'ARP': 0.0,
            'ICMP': 0.0,
            'IGMP': 0.0,
            'IPv': 1.0,
            'LLC': 1.0,
            'Tot sum': pkt_mean * total_pkts,
            'Min': max(pkt_mean - pkt_std, 40.0),
            'Max': pkt_mean + pkt_std,
            'AVG': pkt_mean,
            'Std': pkt_std,
            'Tot size': pkt_mean,
            'IAT': iat_us,
            'Number': total_pkts,
            'Variance': pkt_std * pkt_std,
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
