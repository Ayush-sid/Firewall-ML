"""Train Isolation Forest and Classification models (Random Forest & XGBoost)
from raw CIC-IDS2017 CSV files in data/raw/.

Strict ML practices applied:
- Low-memory per-file ingestion with explicit NaN / Inf / encoding cleanup.
- Label-preserving stratified sampling so rare attack categories are retained.
- Train/test split performed BEFORE fitting any scaler or model.
- Pure real CIC-IDS2017 held-out test metrics reported separately from any
  synthetic SYNFlood supplement (CIC-IDS2017 contains no pure SYNFlood label).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, LabelEncoder, StandardScaler

PYTHON_DIR = Path(__file__).resolve().parent
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from anomaly_detector import ATTACK_CATEGORIES, FEATURE_NAMES, HAS_XGBOOST

if HAS_XGBOOST:
    from xgboost import XGBClassifier

REQUIRED_COLUMNS = {
    "Source IP",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "Label",
}

NUMERIC_COLUMNS = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
]

LABEL_MAP: Dict[str, str] = {
    "BENIGN": "Benign",
    "PortScan": "PortScan",
    "DDoS": "VolumetricFlood",
    "DoS Hulk": "VolumetricFlood",
    "DoS GoldenEye": "VolumetricFlood",
    "DoS slowloris": "VolumetricFlood",
    "DoS Slowhttptest": "VolumetricFlood",
    "FTP-Patator": "Anomalous",
    "SSH-Patator": "Anomalous",
    "Bot": "Anomalous",
    "Web Attack - Brute Force": "Anomalous",
    "Web Attack - XSS": "Anomalous",
    "Web Attack - Sql Injection": "Anomalous",
    "Infiltration": "Anomalous",
    "Heartbleed": "Anomalous",
}

# Per-file sampling caps for high-volume sub-labels (rare attacks kept at 100%).
PER_FILE_LABEL_CAP: Dict[str, int] = {
    "BENIGN": 10000,
    "PortScan": 25000,
    "DDoS": 20000,
    "DoS Hulk": 20000,
}


def generate_syn_flood_supplement(n_samples: int = 4000, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Generate SYNFlood samples because CIC-IDS2017 has no pure SYN flood label."""
    rng = np.random.default_rng(seed)
    pkts = rng.integers(80, 2000, size=n_samples).astype(np.float64)
    bpp = rng.uniform(44.0, 78.0, size=n_samples)
    total_bytes = pkts * bpp
    syns = np.floor(pkts * rng.uniform(0.80, 1.0, size=n_samples))
    acks = rng.integers(0, np.maximum(1, (pkts * 0.10).astype(np.int64)))
    rsts = rng.integers(0, 12, size=n_samples).astype(np.float64)
    ports = rng.integers(1, 5, size=n_samples).astype(np.float64)
    win = rng.uniform(1.0, 10.0, size=n_samples)
    pkt_rate = pkts / win
    byte_rate = total_bytes / win
    syn_ratio = syns / np.maximum(pkts, 1.0)

    X = np.column_stack([
        pkts,
        total_bytes,
        syns,
        acks.astype(np.float64),
        rsts,
        ports,
        pkt_rate,
        byte_rate,
        syn_ratio,
        bpp,
    ])
    y = np.full(n_samples, "SYNFlood", dtype=object)
    return X, y


def load_and_prepare_cicids(
    raw_dir: Path,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, Dict[str, int]]:
    """Stream CIC-IDS2017 CSVs one file at a time, clean, engineer the 10 firewall features."""
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")

    stats = {
        "files": len(csv_files),
        "raw_rows": 0,
        "dropped_nan_label": 0,
        "dropped_unmapped_label": 0,
        "dropped_nan_or_inf": 0,
        "kept_rows": 0,
    }
    X_parts: List[np.ndarray] = []
    y_parts: List[np.ndarray] = []
    raw_lbl_parts: List[np.ndarray] = []

    for idx, csv_path in enumerate(csv_files):
        df = pd.read_csv(
            csv_path,
            usecols=lambda c: c.strip() in REQUIRED_COLUMNS,
            encoding="latin1",
            low_memory=False,
        )
        df.columns = df.columns.str.strip()
        stats["raw_rows"] += len(df)

        # Drop completely blank / NaN-label rows (common in Thursday WebAttacks CSV)
        nan_lbl_mask = df["Label"].isna()
        stats["dropped_nan_label"] += int(nan_lbl_mask.sum())
        df = df.loc[~nan_lbl_mask].copy()

        # Normalize encoding artifact (\x96 en-dash -> ASCII hyphen)
        df["Label"] = (
            df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False)
        )
        mapped = df["Label"].map(LABEL_MAP)
        unmapped_mask = mapped.isna()
        stats["dropped_unmapped_label"] += int(unmapped_mask.sum())
        df = df.loc[~unmapped_mask].copy()
        df["Category"] = mapped.loc[~unmapped_mask].values

        # Coerce numeric columns, treat +/-inf as missing, and drop invalid rows
        for col in NUMERIC_COLUMNS:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        df[NUMERIC_COLUMNS] = df[NUMERIC_COLUMNS].replace([np.inf, -np.inf], np.nan)
        valid_mask = df[NUMERIC_COLUMNS].notna().all(axis=1)
        # Also drop negative packet/byte counts or negative durations
        valid_mask &= (df["Total Fwd Packets"] >= 0) & (df["Total Length of Fwd Packets"] >= 0)
        valid_mask &= df["Flow Duration"] >= 0
        stats["dropped_nan_or_inf"] += int((~valid_mask).sum())
        df = df.loc[valid_mask].copy()

        if df.empty:
            continue

        # Compute per-(src, dst, protocol, minute) unique destination port count
        # on the FULL cleaned file so PortScan reflects true multi-port behaviour.
        port_counts = (
            df.groupby(["Source IP", "Destination IP", "Protocol", "Timestamp"], sort=False)[
                "Destination Port"
            ]
            .nunique()
            .rename("unique_dst_ports")
        )
        df = df.merge(
            port_counts,
            on=["Source IP", "Destination IP", "Protocol", "Timestamp"],
            how="left",
        )

        # Stratified per-file sub-sampling to stay well within available RAM
        sampled_frames: List[pd.DataFrame] = []
        for raw_lbl, sub in df.groupby("Label", sort=False):
            cap = PER_FILE_LABEL_CAP.get(str(raw_lbl))
            if cap is not None and len(sub) > cap:
                sub = sub.sample(n=cap, random_state=seed + idx)
            sampled_frames.append(sub)
        df_s = pd.concat(sampled_frames, ignore_index=True)

        pkts = df_s["Total Fwd Packets"].to_numpy(dtype=np.float64)
        total_bytes = df_s["Total Length of Fwd Packets"].to_numpy(dtype=np.float64)
        syn_cnt = np.clip(df_s["SYN Flag Count"].to_numpy(dtype=np.float64), 0.0, None)
        ack_cnt = np.clip(df_s["ACK Flag Count"].to_numpy(dtype=np.float64), 0.0, None)
        rst_cnt = np.clip(df_s["RST Flag Count"].to_numpy(dtype=np.float64), 0.0, None)
        uniq_ports = np.clip(df_s["unique_dst_ports"].to_numpy(dtype=np.float64), 1.0, None)
        pkt_rate = np.clip(df_s["Flow Packets/s"].to_numpy(dtype=np.float64), 0.0, None)
        byte_rate = np.clip(df_s["Flow Bytes/s"].to_numpy(dtype=np.float64), 0.0, None)
        syn_ratio = syn_cnt / np.maximum(pkts, 1.0)
        bpp = total_bytes / np.maximum(pkts, 1.0)

        X_file = np.column_stack([
            pkts,
            total_bytes,
            syn_cnt,
            ack_cnt,
            rst_cnt,
            uniq_ports,
            pkt_rate,
            byte_rate,
            syn_ratio,
            bpp,
        ])
        X_parts.append(X_file)
        y_parts.append(df_s["Category"].to_numpy(dtype=object))
        raw_lbl_parts.append(df_s["Label"].to_numpy(dtype=object))
        stats["kept_rows"] += len(df_s)
        print(f"  Loaded {csv_path.name}: kept {len(df_s):,} rows")

    return (
        np.vstack(X_parts),
        np.concatenate(y_parts),
        np.concatenate(raw_lbl_parts),
        stats,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Train firewall ML models from CIC-IDS2017 CSVs")
    parser.add_argument("--raw-dir", default="data/raw", help="Directory containing CSV files")
    parser.add_argument("--models-dir", default="models", help="Directory to write .pkl artifacts")
    parser.add_argument(
        "--baseline-out",
        default="data/processed_baseline.npz",
        help="Path to save compact baseline dataset for adaptive feedback retraining",
    )
    parser.add_argument(
        "--classifier",
        choices=["auto", "random_forest", "xgboost"],
        default="auto",
        help="Classifier to save (auto compares both and selects higher macro-F1 on real test data)",
    )
    parser.add_argument(
        "--no-synflood-supplement",
        action="store_true",
        help="Skip synthetic SYNFlood supplement (leaves SYNFlood class untrained)",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    t0 = time.time()
    raw_dir = Path(args.raw_dir)
    models_dir = Path(args.models_dir)
    models_dir.mkdir(parents=True, exist_ok=True)

    print(f"[1/5] Loading and cleaning CSV files from {raw_dir} ...")
    X_real, y_real, raw_lbl_real, stats = load_and_prepare_cicids(raw_dir, seed=args.seed)
    print(f"Summary: {json.dumps(stats)}")
    print("Real dataset category distribution:")
    for cat in ATTACK_CATEGORIES:
        cnt = int(np.sum(y_real == cat))
        if cnt:
            print(f"  {cat:18s}: {cnt:,}")

    # Strict featurization ordering: split BEFORE fitting any scaler or model.
    X_tr_real, X_te_real, y_tr_real, y_te_real = train_test_split(
        X_real,
        y_real,
        test_size=0.2,
        stratify=y_real,
        random_state=args.seed,
    )

    if not args.no_synflood_supplement:
        X_syn, y_syn = generate_syn_flood_supplement(n_samples=4000, seed=args.seed)
        X_syn_tr, X_syn_te, y_syn_tr, y_syn_te = train_test_split(
            X_syn, y_syn, test_size=0.2, random_state=args.seed
        )
        X_train = np.vstack([X_tr_real, X_syn_tr])
        y_train = np.concatenate([y_tr_real, y_syn_tr])
        X_test_all = np.vstack([X_te_real, X_syn_te])
        y_test_all = np.concatenate([y_te_real, y_syn_te])
        print("Added synthetic SYNFlood supplement (3,200 train / 800 test) because CIC-IDS2017 has no SYNFlood label.")
    else:
        X_train, y_train = X_tr_real, y_tr_real
        X_test_all, y_test_all = X_te_real, y_te_real

    # 2. Fit Isolation Forest ONLY on real CIC-IDS2017 Benign training flows
    print("\n[2/5] Training Isolation Forest on real Benign training flows ...")
    benign_tr_mask = y_tr_real == "Benign"
    X_if_tr = np.clip(X_tr_real[benign_tr_mask], 0.0, None)
    if_scaler = make_pipeline(FunctionTransformer(np.log1p), StandardScaler())
    X_if_tr_scaled = if_scaler.fit_transform(X_if_tr)

    iso_forest = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=args.seed,
        n_jobs=-1,
    )
    iso_forest.fit(X_if_tr_scaled)

    # Evaluate Isolation Forest on held-out REAL test set
    X_if_te_scaled = if_scaler.transform(np.clip(X_te_real, 0.0, None))
    if_scores = -iso_forest.decision_function(X_if_te_scaled)
    if_preds = iso_forest.predict(X_if_te_scaled)  # -1 anomaly, 1 normal
    benign_te_mask = y_te_real == "Benign"
    attack_te_mask = ~benign_te_mask
    if_fpr = float(np.mean(if_preds[benign_te_mask] == -1))
    if_tpr = float(np.mean(if_preds[attack_te_mask] == -1))
    if_auc = float(roc_auc_score(attack_te_mask.astype(int), if_scores))
    print(f"  Real test AUROC: {if_auc:.4f}")
    print(f"  Real test Benign FPR (flagged as anomaly): {if_fpr:.2%}")
    print(f"  Real test Attack TPR (flagged as anomaly): {if_tpr:.2%}")

    # 3. Fit Scaler + compare Random Forest vs XGBoost on identical split
    print("\n[3/5] Training & comparing classifiers on held-out test set ...")
    label_encoder = LabelEncoder()
    label_encoder.fit(ATTACK_CATEGORIES)
    y_train_enc = label_encoder.transform(y_train)
    y_te_real_enc = label_encoder.transform(y_te_real)
    y_test_all_enc = label_encoder.transform(y_test_all)

    clf_scaler = StandardScaler()
    X_train_scaled = clf_scaler.fit_transform(X_train)
    X_te_real_scaled = clf_scaler.transform(X_te_real)
    X_test_all_scaled = clf_scaler.transform(X_test_all)

    candidates: Dict[str, object] = {
        "random_forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=16,
            class_weight="balanced",
            random_state=args.seed,
            n_jobs=-1,
        )
    }
    if HAS_XGBOOST:
        candidates["xgboost"] = XGBClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.9,
            colsample_bytree=0.9,
            tree_method="hist",
            eval_metric="mlogloss",
            random_state=args.seed,
            n_jobs=-1,
        )

    results: Dict[str, Dict[str, object]] = {}
    real_labels_present = sorted(np.unique(y_te_real_enc))
    real_label_names = [label_encoder.inverse_transform([i])[0] for i in real_labels_present]

    for name, model in candidates.items():
        if args.classifier != "auto" and name != args.classifier:
            continue
        t_fit = time.time()
        model.fit(X_train_scaled, y_train_enc)
        fit_sec = time.time() - t_fit

        preds_real = model.predict(X_te_real_scaled)
        preds_all = model.predict(X_test_all_scaled)

        acc_real = float(accuracy_score(y_te_real_enc, preds_real))
        macro_f1_real = float(
            f1_score(y_te_real_enc, preds_real, labels=real_labels_present, average="macro")
        )
        weighted_f1_real = float(f1_score(y_te_real_enc, preds_real, average="weighted"))
        macro_f1_all = float(f1_score(y_test_all_enc, preds_all, average="macro"))

        results[name] = {
            "model": model,
            "fit_sec": fit_sec,
            "acc_real": acc_real,
            "macro_f1_real": macro_f1_real,
            "weighted_f1_real": weighted_f1_real,
            "macro_f1_all": macro_f1_all,
        }
        print(f"\n--- {name} (fit={fit_sec:.1f}s) ---")
        print(
            f"  REAL CIC-IDS2017 Test | accuracy={acc_real:.4f} | "
            f"macro_f1={macro_f1_real:.4f} | weighted_f1={weighted_f1_real:.4f}"
        )
        print(
            classification_report(
                y_te_real_enc,
                preds_real,
                labels=real_labels_present,
                target_names=real_label_names,
                digits=4,
                zero_division=0,
            )
        )
        print("  Confusion matrix (real test, rows=true, cols=pred):")
        print(confusion_matrix(y_te_real_enc, preds_real, labels=real_labels_present))

    if args.classifier == "auto":
        best_name = max(results.keys(), key=lambda k: float(results[k]["macro_f1_real"]))
    else:
        best_name = args.classifier
    best_model = results[best_name]["model"]
    print(f"\n[4/5] Selected classifier: {best_name} (real macro_f1={results[best_name]['macro_f1_real']:.4f})")

    # Save artifacts in exact schema expected by HybridMLModels
    if_path = models_dir / "isolation_forest.pkl"
    clf_path = models_dir / "classifier.pkl"

    joblib.dump(
        {
            "scaler": if_scaler,
            "model": iso_forest,
            "feature_names": FEATURE_NAMES,
            "trained_on": "CIC-IDS2017",
            "real_test_auc": round(if_auc, 4),
            "real_test_fpr": round(if_fpr, 4),
            "real_test_tpr": round(if_tpr, 4),
        },
        if_path,
    )
    joblib.dump(
        {
            "scaler": clf_scaler,
            "label_encoder": label_encoder,
            "model": best_model,
            "classifier_type": best_name,
            "feature_names": FEATURE_NAMES,
            "trained_on": "CIC-IDS2017" + ("" if args.no_synflood_supplement else "+synflood_supplement"),
            "real_test_accuracy": round(float(results[best_name]["acc_real"]), 4),
            "real_test_macro_f1": round(float(results[best_name]["macro_f1_real"]), 4),
        },
        clf_path,
    )

    # Save compact stratified baseline for adaptive feedback retraining
    baseline_path = Path(args.baseline_out)
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    # Keep up to 25,000 rows per class from training set so adaptive retrain stays fast
    keep_idx: List[np.ndarray] = []
    rng = np.random.default_rng(args.seed)
    for cat in ATTACK_CATEGORIES:
        idxs = np.where(y_train == cat)[0]
        if len(idxs) > 10000:
            idxs = rng.choice(idxs, size=10000, replace=False)
        if len(idxs):
            keep_idx.append(idxs)
    sel = np.concatenate(keep_idx)
    np.savez_compressed(
        baseline_path,
        X=X_train[sel].astype(np.float32),
        y=y_train[sel].astype(str),
    )

    print(
        f"[5/5] Saved {if_path}, {clf_path}, and {baseline_path} "
        f"(total {time.time() - t0:.1f}s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
