#!/usr/bin/env python3
# ============================================================================
#  SentinelFirewall v4
#  Created by: Manaf AL-Dulaimi
#  © 2026 Manaf AL-Dulaimi. All rights reserved.
# ============================================================================

"""
train_eta_model.py — SentinelFirewall v5
Trains the Encrypted Traffic Analysis ML model on CIC-IDS2017 / CTU-13 datasets.
Exports to ONNX for on-device inference in EncryptedTrafficAnalyst.cpp.
Usage:
  python3 train_eta_model.py --dataset /path/to/CICIDS2017 --output /var/lib/sentinel/eta_model.onnx
Requirements:
  pip install scikit-learn lightgbm onnxmltools skl2onnx pandas numpy
"""
import argparse
import os
import sys
import json
import numpy as np
try:
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, roc_auc_score
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    print("[WARN] scikit-learn not installed. Using synthetic demo training.")
try:
    import lightgbm as lgb
    HAS_LGB = True
except ImportError:
    HAS_LGB = False
FEATURE_ORDER = [
    "pkt_len_mean", "pkt_len_variance", "pkt_len_std", "pkt_len_min", "pkt_len_max",
    "pkt_len_entropy", "iat_mean", "iat_variance", "iat_std", "iat_cv",
    "total_packets", "total_bytes", "byte_entropy", "uplink_ratio",
    "burst_ratio", "has_sni", "flow_duration_s", "bytes_per_second"
]
CICIDS_COLUMN_MAP = {
    "Packet Length Mean":     "pkt_len_mean",
    "Packet Length Variance": "pkt_len_variance",
    "Packet Length Std":      "pkt_len_std",
    "Min Packet Length":      "pkt_len_min",
    "Max Packet Length":      "pkt_len_max",
    "Flow IAT Mean":          "iat_mean",
    "Flow IAT Std":           "iat_std",
    "Total Fwd Packets":      "total_packets",
    "Total Length of Fwd Packets": "total_bytes",
    "Flow Duration":          "flow_duration_s",
    "Label":                  "label"
}
ENCRYPTED_ATTACK_LABELS = {
    "BENIGN": 0,
    "Bot": 1,
    "DDoS": 1,
    "DoS GoldenEye": 1,
    "DoS Hulk": 1,
    "DoS Slowhttptest": 1,
    "DoS slowloris": 1,
    "FTP-Patator": 1,
    "Heartbleed": 1,
    "Infiltration": 1,
    "PortScan": 1,
    "SSH-Patator": 1,
    "Web Attack - Brute Force": 1,
    "Web Attack - XSS": 1,
    "Web Attack - Sql Injection": 1,
}
def generate_synthetic_dataset(n_samples: int = 10000) -> tuple:
    """
    Generate synthetic training data for demo purposes when real dataset unavailable.
    Reflects statistical patterns of real malicious vs benign encrypted flows.
    """
    print(f"[INFO] Generating {n_samples} synthetic flow samples...")
    np.random.seed(42)
    n_benign  = n_samples // 2
    n_malicious = n_samples - n_benign
    def gen_benign(n):
        return {
            "pkt_len_mean":      np.random.normal(800,  400, n).clip(60, 1500),
            "pkt_len_variance":  np.random.normal(150000, 80000, n).clip(1000, 500000),
            "pkt_len_std":       np.random.normal(400, 200, n).clip(30, 1000),
            "pkt_len_min":       np.random.randint(40, 200, n).astype(float),
            "pkt_len_max":       np.random.randint(800, 1500, n).astype(float),
            "pkt_len_entropy":   np.random.normal(3.5, 0.8, n).clip(1.0, 5.0),
            "iat_mean":          np.random.exponential(500, n).clip(5, 5000),
            "iat_variance":      np.random.exponential(200000, n).clip(100, 2000000),
            "iat_std":           np.random.exponential(450, n).clip(10, 1500),
            "iat_cv":            np.random.normal(0.9, 0.4, n).clip(0.05, 3.0),
            "total_packets":     np.random.randint(10, 500, n).astype(float),
            "total_bytes":       np.random.exponential(50000, n).clip(500, 2000000),
            "byte_entropy":      np.random.normal(6.5, 0.8, n).clip(3.0, 8.0),
            "uplink_ratio":      np.random.beta(2, 4, n),
            "burst_ratio":       np.random.beta(1, 5, n),
            "has_sni":           np.random.binomial(1, 0.92, n).astype(float),
            "flow_duration_s":   np.random.exponential(30, n).clip(0.1, 300),
            "bytes_per_second":  np.random.exponential(2000, n).clip(10, 50000),
        }
    def gen_malicious(n):
        n_c2   = n // 3
        n_exfil= n // 3
        n_bot  = n - n_c2 - n_exfil
        c2 = {
            "pkt_len_mean":      np.random.normal(150, 50, n_c2).clip(40, 400),
            "pkt_len_variance":  np.random.normal(2000, 1000, n_c2).clip(100, 10000),
            "pkt_len_std":       np.random.normal(45, 20, n_c2).clip(10, 100),
            "pkt_len_min":       np.random.randint(40, 100, n_c2).astype(float),
            "pkt_len_max":       np.random.randint(200, 500, n_c2).astype(float),
            "pkt_len_entropy":   np.random.normal(2.5, 0.5, n_c2).clip(1.0, 4.0),
            "iat_mean":          np.random.normal(30000, 5000, n_c2).clip(5000, 60000),
            "iat_variance":      np.random.normal(1000, 500, n_c2).clip(100, 5000),
            "iat_std":           np.random.normal(32, 10, n_c2).clip(5, 80),
            "iat_cv":            np.random.normal(0.05, 0.02, n_c2).clip(0.01, 0.15),
            "total_packets":     np.random.randint(50, 200, n_c2).astype(float),
            "total_bytes":       np.random.normal(15000, 5000, n_c2).clip(1000, 50000),
            "byte_entropy":      np.random.normal(7.8, 0.15, n_c2).clip(7.0, 8.0),
            "uplink_ratio":      np.random.beta(2, 2, n_c2),
            "burst_ratio":       np.random.normal(0.05, 0.02, n_c2).clip(0, 0.15),
            "has_sni":           np.random.binomial(1, 0.3, n_c2).astype(float),
            "flow_duration_s":   np.random.exponential(120, n_c2).clip(30, 600),
            "bytes_per_second":  np.random.normal(120, 40, n_c2).clip(10, 500),
        }
        exfil = {
            "pkt_len_mean":      np.random.normal(1200, 200, n_exfil).clip(800, 1500),
            "pkt_len_variance":  np.random.normal(50000, 20000, n_exfil).clip(1000, 200000),
            "pkt_len_std":       np.random.normal(220, 80, n_exfil).clip(30, 400),
            "pkt_len_min":       np.random.randint(40, 100, n_exfil).astype(float),
            "pkt_len_max":       np.full(n_exfil, 1460.0),
            "pkt_len_entropy":   np.random.normal(7.9, 0.05, n_exfil).clip(7.5, 8.0),
            "iat_mean":          np.random.normal(50, 20, n_exfil).clip(5, 200),
            "iat_variance":      np.random.normal(500, 200, n_exfil).clip(10, 2000),
            "iat_std":           np.random.normal(22, 8, n_exfil).clip(3, 50),
            "iat_cv":            np.random.normal(0.45, 0.1, n_exfil).clip(0.1, 0.8),
            "total_packets":     np.random.randint(200, 5000, n_exfil).astype(float),
            "total_bytes":       np.random.exponential(5000000, n_exfil).clip(100000, 50000000),
            "byte_entropy":      np.random.normal(7.95, 0.02, n_exfil).clip(7.8, 8.0),
            "uplink_ratio":      np.random.normal(0.88, 0.05, n_exfil).clip(0.75, 0.99),
            "burst_ratio":       np.random.beta(3, 2, n_exfil),
            "has_sni":           np.random.binomial(1, 0.6, n_exfil).astype(float),
            "flow_duration_s":   np.random.normal(180, 60, n_exfil).clip(30, 600),
            "bytes_per_second":  np.random.exponential(30000, n_exfil).clip(1000, 200000),
        }
        combined = {}
        for key in FEATURE_ORDER:
            combined[key] = np.concatenate([c2[key], exfil[key],
                                             np.random.normal(500, 200, n_bot).clip(100, 1000)])
        return combined
    benign_data  = gen_benign(n_benign)
    mal_data     = gen_malicious(n_malicious)
    X_b = np.column_stack([benign_data[f]   for f in FEATURE_ORDER])
    X_m = np.column_stack([mal_data[f]      for f in FEATURE_ORDER])
    X = np.vstack([X_b, X_m])
    y = np.concatenate([np.zeros(n_benign), np.ones(n_malicious)])
    idx = np.random.permutation(len(y))
    return X[idx], y[idx]
def train_model(X_train, y_train, model_type="random_forest"):
    """Train the classification model."""
    if model_type == "lightgbm" and HAS_LGB:
        print("[INFO] Training LightGBM classifier...")
        model = lgb.LGBMClassifier(
            n_estimators=500,
            max_depth=8,
            learning_rate=0.05,
            num_leaves=63,
            feature_fraction=0.8,
            bagging_fraction=0.8,
            bagging_freq=5,
            min_child_samples=20,
            n_jobs=-1,
            random_state=42,
            class_weight="balanced"
        )
    else:
        print("[INFO] Training Random Forest classifier...")
        model = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_leaf=5,
            n_jobs=-1,
            random_state=42,
            class_weight="balanced"
        )
    scaler = StandardScaler()
    pipeline = Pipeline([("scaler", scaler), ("model", model)])
    pipeline.fit(X_train, y_train)
    return pipeline
def export_to_onnx(pipeline, output_path: str, n_features: int):
    """Export trained model to ONNX format for C++ inference."""
    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        import onnx
        initial_type = [("float_input", FloatTensorType([None, n_features]))]
        onnx_model = convert_sklearn(pipeline, initial_types=initial_type,
                                      target_opset=12)
        with open(output_path, "wb") as f:
            f.write(onnx_model.SerializeToString())
        print(f"[OK] ONNX model saved to {output_path}")
        import onnxruntime as ort
        sess = ort.InferenceSession(output_path)
        print(f"[OK] ONNX model verified — inputs: {sess.get_inputs()[0].shape}")
        return True
    except ImportError as e:
        print(f"[WARN] ONNX export skipped ({e}). Saving sklearn pickle instead.")
        import pickle
        pkl_path = output_path.replace(".onnx", ".pkl")
        with open(pkl_path, "wb") as f:
            pickle.dump(pipeline, f)
        print(f"[OK] Sklearn model saved to {pkl_path}")
        return False
def evaluate_model(pipeline, X_test, y_test):
    """Print evaluation metrics."""
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    print("\n[INFO] Model evaluation:")
    print(classification_report(y_test, y_pred,
                                  target_names=["Benign", "Malicious"]))
    try:
        auc = roc_auc_score(y_test, y_prob)
        print(f"  ROC-AUC: {auc:.4f}")
    except Exception:
        pass
    if hasattr(pipeline.named_steps["model"], "feature_importances_"):
        imps = pipeline.named_steps["model"].feature_importances_
        top = sorted(zip(FEATURE_ORDER, imps), key=lambda x: -x[1])[:5]
        print("\n  Top 5 features:")
        for name, imp in top:
            print(f"    {name}: {imp:.4f}")
def main():
    parser = argparse.ArgumentParser(description="Train ETA ML model for SentinelFirewall v5")
    parser.add_argument("--dataset", help="Path to CIC-IDS2017 CSV directory", default=None)
    parser.add_argument("--output",  help="Output ONNX path",
                        default="/var/lib/sentinel/eta_model.onnx")
    parser.add_argument("--model",   choices=["random_forest", "lightgbm"],
                        default="random_forest")
    parser.add_argument("--samples", type=int, default=50000,
                        help="Synthetic samples if no dataset (default: 50000)")
    args = parser.parse_args()
    if not HAS_SKLEARN:
        print("[ERROR] scikit-learn is required: pip install scikit-learn onnxmltools skl2onnx pandas numpy")
        sys.exit(1)
    if args.dataset and os.path.isdir(args.dataset):
        print(f"[INFO] Loading CIC-IDS2017 dataset from {args.dataset}...")
        dfs = []
        for fname in os.listdir(args.dataset):
            if fname.endswith(".csv"):
                try:
                    df = pd.read_csv(os.path.join(args.dataset, fname), low_memory=False)
                    df.columns = df.columns.str.strip()
                    dfs.append(df)
                    print(f"  Loaded {fname}: {len(df)} rows")
                except Exception as e:
                    print(f"  Skipped {fname}: {e}")
        if dfs:
            df = pd.concat(dfs, ignore_index=True)
            available = {k: v for k, v in CICIDS_COLUMN_MAP.items() if k in df.columns}
            df = df.rename(columns=available)
            df["label_binary"] = df["label"].map(ENCRYPTED_ATTACK_LABELS).fillna(1)
            feat_cols = [c for c in FEATURE_ORDER if c in df.columns]
            missing = [c for c in FEATURE_ORDER if c not in df.columns]
            if missing:
                print(f"[WARN] Missing columns (will use 0): {missing}")
                for m in missing:
                    df[m] = 0.0
            df = df.replace([np.inf, -np.inf], np.nan).fillna(0)
            X = df[FEATURE_ORDER].values.astype(np.float32)
            y = df["label_binary"].values
        else:
            print("[WARN] No CSVs found — using synthetic data")
            X, y = generate_synthetic_dataset(args.samples)
    else:
        print(f"[INFO] No dataset specified — generating {args.samples} synthetic samples")
        X, y = generate_synthetic_dataset(args.samples)
    X = np.nan_to_num(X.astype(np.float32), nan=0.0, posinf=1e6, neginf=-1e6)
    print(f"\n[INFO] Dataset: {len(X)} samples, {X.shape[1]} features")
    print(f"  Benign: {(y==0).sum()} ({100*(y==0).mean():.1f}%)")
    print(f"  Malicious: {(y==1).sum()} ({100*(y==1).mean():.1f}%)")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)
    pipeline = train_model(X_train, y_train, args.model)
    evaluate_model(pipeline, X_test, y_test)
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    export_to_onnx(pipeline, args.output, X.shape[1])
    meta = {
        "feature_order":   FEATURE_ORDER,
        "threshold":       0.85,
        "model_type":      args.model,
        "n_features":      len(FEATURE_ORDER),
        "training_samples":len(X_train),
    }
    meta_path = args.output.replace(".onnx", "_meta.json")
    with open(meta_path, "w") as f:
        json.dump(meta, f, indent=2)
    print(f"[OK] Model metadata saved to {meta_path}")
    print("\n[DONE] Copy eta_model.onnx to /var/lib/sentinel/ and restart sentinel.")
if __name__ == "__main__":
    main()