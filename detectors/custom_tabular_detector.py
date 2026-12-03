"""
Universal Custom Tabular AI Detector for NIDS.
Menyimpan dan menjalankan satu atau lebih skema model tabel numerik kustom yang dilatih
oleh Superadmin (mis. DNS Data Exfiltration 20 fitur, IoT dataset, UNSW-NB15, dsb.).
"""

import os
import threading
import joblib
import numpy as np
import pandas as pd


class CustomTabularDetector:
    def __init__(self, model_path=None):
        self._lock = threading.RLock()
        self.model_path = model_path
        self.schemas = []  # list of dicts: {name, features, scaler, model, label_encoder, classes, metrics}
        if model_path and os.path.exists(model_path):
            self.reload(model_path)

    def reload(self, model_path=None):
        target_path = model_path or self.model_path
        if not target_path or not os.path.exists(target_path):
            with self._lock:
                self.model_path = target_path
                self.schemas = []
            return True, "Belum ada model tabel kustom."
        try:
            bundle = joblib.load(target_path)
            schemas = bundle.get('schemas', []) if isinstance(bundle, dict) else []
            with self._lock:
                self.model_path = target_path
                self.schemas = list(schemas)
            return True, f"{len(schemas)} model tabel kustom berhasil dimuat ulang."
        except Exception as exc:
            return False, f"Gagal memuat model tabel kustom: {exc}"

    def get_model_info(self):
        with self._lock:
            all_classes = []
            schema_summaries = []
            accs = []
            f1s = []
            for sc in self.schemas:
                cls_sc = [str(c) for c in sc.get('classes', [])]
                for c in cls_sc:
                    if c not in all_classes:
                        all_classes.append(c)
                met = sc.get('metrics') or {}
                if met.get('accuracy') is not None:
                    accs.append(float(met['accuracy']))
                if met.get('f1_weighted') is not None:
                    f1s.append(float(met['f1_weighted']))
                schema_summaries.append({
                    'name': sc.get('name', 'Custom Schema'),
                    'feature_count': len(sc.get('features', [])),
                    'classes': cls_sc,
                    'accuracy': met.get('accuracy'),
                    'f1_weighted': met.get('f1_weighted'),
                })
            avg_acc = (sum(accs) / len(accs)) if accs else None
            avg_f1 = (sum(f1s) / len(f1s)) if f1s else None
            return {
                'loaded': len(self.schemas) > 0,
                'algorithm': 'XGBoost Multi-Schema Tabular',
                'schema_count': len(self.schemas),
                'schemas': schema_summaries,
                'classes': all_classes,
                'metrics': {'accuracy': avg_acc, 'f1_weighted': avg_f1},
                'model_path': self.model_path or '',
                'has_backup': bool(self.model_path and os.path.exists(self.model_path + '.bak')),
            }

    def match_and_predict_df(self, df):
        """
        Mencari skema model tabel kustom yang cocok dengan kolom CSV `df` dan melakukan prediksi batch.
        Mengembalikan None jika tidak ada skema yang cocok, atau dict hasil prediksi.
        """
        if df is None or len(df) == 0:
            return None

        col_map = {str(c).lower().strip(): c for c in df.columns}
        with self._lock:
            schemas_snap = list(self.schemas)

        best_schema = None
        best_match_count = 0
        for sc in schemas_snap:
            feats = sc.get('features') or []
            if not feats:
                continue
            if all(f.lower().strip() in col_map for f in feats):
                if len(feats) > best_match_count:
                    best_schema = sc
                    best_match_count = len(feats)

        if best_schema is None:
            return None

        feats = best_schema['features']
        actual_cols = [col_map[f.lower().strip()] for f in feats]
        sub = df[actual_cols].copy()
        for ac in actual_cols:
            sub[ac] = pd.to_numeric(sub[ac], errors='coerce')
        sub.replace([np.inf, -np.inf], np.nan, inplace=True)
        sub = sub.fillna(0.0)

        X = sub.values.astype(np.float32)
        scaler = best_schema.get('scaler')
        xgb = best_schema.get('model')
        le = best_schema.get('label_encoder')
        classes = best_schema.get('classes') or []

        X_sc = scaler.transform(X) if scaler is not None else X
        pred_idxs = xgb.predict(X_sc)
        probs = xgb.predict_proba(X_sc)
        confs = np.max(probs, axis=1) * 100.0

        results = []
        for idx_p, conf in zip(pred_idxs, confs):
            if le is not None and isinstance(idx_p, (int, np.integer)):
                lbl = str(le.inverse_transform([idx_p])[0])
            elif isinstance(idx_p, (int, np.integer)) and idx_p < len(classes):
                lbl = str(classes[idx_p])
            else:
                lbl = str(idx_p)
            is_atk = lbl.lower() not in ('normal', 'benign', 'safe', '0', 'valid')
            results.append({
                'is_attack': is_atk,
                'label': lbl,
                'confidence': round(float(conf), 1),
            })

        return {
            'schema_name': best_schema.get('name', 'Custom Tabular Model'),
            'feature_count': len(feats),
            'predictions': results,
        }


def _load_custom_tabular_detector():
    try:
        from config import Config
        path = Config.CUSTOM_TABULAR_MODEL_PATH
    except Exception:
        base = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        path = os.path.join(base, 'data', 'custom_tabular_models.pkl')
    return CustomTabularDetector(model_path=path)


custom_tabular_detector = _load_custom_tabular_detector()

