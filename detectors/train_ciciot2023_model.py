"""
Training Script for CIC-IoT-2023 Network Intrusion Detection using Pure XGBoost.
Trains a parallel multi-class XGBoost classifier (8 attack categories, 39 numeric features)
so Verix supports Dual-Dataset Tier 3 Detection (CICIDS2017 + CIC-IoT-2023) without
removing or modifying the existing CICIDS2017 model.
"""
import os
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, classification_report
from xgboost import XGBClassifier

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DATASET_DIR = r"d:\Semester 5\AI KSI\Dataset\CIC-IoT-2023"
TRAIN_PATH = os.path.join(DATASET_DIR, "train.parquet")
TEST_PATH = os.path.join(DATASET_DIR, "test.parquet")
MODEL_OUT = os.path.join(BASE_DIR, "ciciot2023_model.pkl")
SAMPLE_OUT_APP = os.path.join(BASE_DIR, "data", "sample_ciciot2023_test.csv")
SAMPLE_OUT_DS = os.path.join(DATASET_DIR, "Sample_CIC_IoT_2023_Siap_Uji.csv")

CICIOT2023_39_FEATURES = [
    'Header_Length', 'Protocol Type', 'Time_To_Live', 'Rate',
    'fin_flag_number', 'syn_flag_number', 'rst_flag_number', 'psh_flag_number',
    'ack_flag_number', 'ece_flag_number', 'cwr_flag_number',
    'ack_count', 'syn_count', 'fin_count', 'rst_count',
    'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP', 'SSH', 'IRC',
    'TCP', 'UDP', 'DHCP', 'ARP', 'ICMP', 'IGMP', 'IPv', 'LLC',
    'Tot sum', 'Min', 'Max', 'AVG', 'Std', 'Tot size', 'IAT', 'Number', 'Variance'
]


def _stratified_sample(df, label_col, max_per_class, seed=42):
    parts = []
    for _, grp in df.groupby(label_col):
        if len(grp) > max_per_class:
            parts.append(grp.sample(n=max_per_class, random_state=seed))
        else:
            parts.append(grp)
    return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def main():
    t0 = time.perf_counter()
    print("=" * 64)
    print("  VERIX - Training Parallel XGBoost Model (CIC-IoT-2023)")
    print("=" * 64)

    df_train_full = pd.read_parquet(TRAIN_PATH)
    df_test_full = pd.read_parquet(TEST_PATH)
    print(f"[1/5] Loaded TRAIN={len(df_train_full):,} | TEST={len(df_test_full):,}")

    # Balanced stratified training sample (keeps all minority classes like Web-based & BruteForce intact!)
    df_train = _stratified_sample(df_train_full, 'attack_class', max_per_class=80000, seed=42)
    df_test = _stratified_sample(df_test_full, 'attack_class', max_per_class=15000, seed=99)
    print(f"[2/5] Stratified TRAIN={len(df_train):,} | Eval TEST={len(df_test):,}")

    features = [c for c in CICIOT2023_39_FEATURES if c in df_train.columns]
    X_train = df_train[features].replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(np.float64).values
    X_test = df_test[features].replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(np.float64).values

    le = LabelEncoder()
    y_train = le.fit_transform(df_train['attack_class'].astype(str))
    y_test = le.transform(df_test['attack_class'].astype(str))
    classes = [str(c) for c in le.classes_]
    print(f"[3/5] Features={len(features)} | Classes ({len(classes)}): {classes}")

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    print("[4/5] Training XGBClassifier (tree_method='hist')...")
    xgb = XGBClassifier(
        n_estimators=250,
        max_depth=8,
        learning_rate=0.10,
        subsample=0.85,
        colsample_bytree=0.85,
        reg_alpha=0.1,
        reg_lambda=1.0,
        tree_method='hist',
        objective='multi:softprob',
        num_class=len(classes),
        eval_metric='mlogloss',
        n_jobs=-1,
        random_state=42
    )
    xgb.fit(X_train_s, y_train)

    y_pred = xgb.predict(X_test_s)
    acc = float(accuracy_score(y_test, y_pred))
    f1_w = float(f1_score(y_test, y_pred, average='weighted'))
    f1_m = float(f1_score(y_test, y_pred, average='macro'))
    prec_w = float(precision_score(y_test, y_pred, average='weighted'))
    rec_w = float(recall_score(y_test, y_pred, average='weighted'))

    print(f"\n[5/5] Unseen Test Evaluation ({len(y_test):,} rows):")
    print(f"  Accuracy    : {acc*100:.2f}%")
    print(f"  F1-Weighted : {f1_w*100:.2f}%")
    print(f"  F1-Macro    : {f1_m*100:.2f}%")
    print(classification_report(y_test, y_pred, target_names=classes, digits=4))

    bundle = {
        'xgb_model': xgb,
        'scaler': scaler,
        'label_encoder': le,
        'features': features,
        'classes': classes,
        'algorithm': 'XGBoost (CIC-IoT-2023)',
        'dataset': 'CIC-IoT-2023',
        'metrics': {
            'accuracy': round(acc, 4),
            'f1_weighted': round(f1_w, 4),
            'f1_macro': round(f1_m, 4),
            'precision_weighted': round(prec_w, 4),
            'recall_weighted': round(rec_w, 4),
            'train_rows': int(len(df_train)),
            'test_rows': int(len(df_test)),
        }
    }
    joblib.dump(bundle, MODEL_OUT, compress=3)
    size_mb = os.path.getsize(MODEL_OUT) / (1024 * 1024)
    print(f"Saved model bundle: {MODEL_OUT} ({size_mb:.2f} MB)")

    # Generate 300-row unseen sample CSV (no Label columns) for 1-click Analisis CSV testing
    sample_targets = {
        'Benign': 80,
        'DDoS': 55,
        'DoS': 40,
        'Recon': 45,
        'Web-based': 30,
        'BruteForce': 20,
        'Spoofing': 15,
        'Mirai': 15,
    }
    sample_parts = []
    for cls_name, cnt in sample_targets.items():
        grp = df_test_full[df_test_full['attack_class'] == cls_name]
        if len(grp) > 0:
            sample_parts.append(grp.sample(n=min(cnt, len(grp)), random_state=77))
    df_sample = pd.concat(sample_parts, ignore_index=True).sample(frac=1.0, random_state=77)
    df_sample_nolabel = df_sample[features].copy()

    os.makedirs(os.path.dirname(SAMPLE_OUT_APP), exist_ok=True)
    df_sample_nolabel.to_csv(SAMPLE_OUT_APP, index=False)
    df_sample_nolabel.to_csv(SAMPLE_OUT_DS, index=False)
    print(f"Saved sample CSVs ({len(df_sample_nolabel)} rows, {os.path.getsize(SAMPLE_OUT_APP)/1024:.1f} KB):")
    print(f"  - {SAMPLE_OUT_APP}")
    print(f"  - {SAMPLE_OUT_DS}")
    print(f"Done in {time.perf_counter() - t0:.1f}s")


if __name__ == '__main__':
    main()
