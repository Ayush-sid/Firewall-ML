"""ML anomaly detection (Isolation Forest), attack classification (Random Forest / XGBoost),
and adaptive feedback-driven retraining.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, LabelEncoder, StandardScaler

try:
    from xgboost import XGBClassifier

    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

FEATURE_NAMES: List[str] = [
    "packet_count",
    "bytes",
    "syn_count",
    "ack_count",
    "rst_count",
    "unique_dst_ports",
    "packet_rate",
    "byte_rate",
    "syn_ratio",
    "bytes_per_packet",
]

ATTACK_CATEGORIES: List[str] = [
    "Benign",
    "PortScan",
    "SYNFlood",
    "VolumetricFlood",
    "Anomalous",
]


def extract_features(event: Dict[str, Any]) -> List[float]:
    """Convert a flow event dictionary into the fixed 10-element ML feature vector."""
    packet_count = float(max(int(event.get("packet_count", 0)), 0))
    byte_count = float(max(int(event.get("bytes", 0)), 0))
    syn_count = float(max(int(event.get("syn_count", 0)), 0))
    ack_count = float(max(int(event.get("ack_count", 0)), 0))
    rst_count = float(max(int(event.get("rst_count", 0)), 0))
    unique_ports = float(max(int(event.get("unique_dst_ports", 1)), 1))
    window_sec = float(max(float(event.get("window_sec", 5.0)), 0.1))

    packet_rate = float(event.get("packet_rate", packet_count / window_sec))
    byte_rate = float(event.get("byte_rate", byte_count / window_sec))
    syn_ratio = syn_count / max(packet_count, 1.0)
    bytes_per_packet = byte_count / max(packet_count, 1.0)

    return [
        packet_count,
        byte_count,
        syn_count,
        ack_count,
        rst_count,
        unique_ports,
        packet_rate,
        byte_rate,
        syn_ratio,
        bytes_per_packet,
    ]


def _generate_bootstrap_dataset(seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Generate a calibrated synthetic flow dataset across benign and attack profiles."""
    rng = np.random.default_rng(seed)
    rows: List[List[float]] = []
    labels: List[str] = []

    # 1. Benign normal flows
    for _ in range(320):
        pkts = rng.integers(5, 80)
        bpp = rng.uniform(80, 1200)
        total_bytes = pkts * bpp
        syns = rng.integers(1, max(2, int(pkts * 0.15)))
        acks = max(1, int(pkts * rng.uniform(0.5, 0.9)))
        rsts = rng.integers(0, 2)
        ports = rng.integers(1, 3)
        win = 5.0
        rows.append([
            float(pkts), float(total_bytes), float(syns), float(acks), float(rsts),
            float(ports), pkts / win, total_bytes / win, syns / pkts, bpp,
        ])
        labels.append("Benign")

    # 2. PortScan flows
    for _ in range(90):
        ports = rng.integers(12, 120)
        pkts = ports * rng.integers(1, 3)
        bpp = rng.uniform(44, 74)
        total_bytes = pkts * bpp
        syns = int(pkts * rng.uniform(0.7, 1.0))
        acks = rng.integers(0, max(1, int(pkts * 0.1)))
        rsts = rng.integers(2, max(3, int(pkts * 0.6)))
        win = 5.0
        rows.append([
            float(pkts), float(total_bytes), float(syns), float(acks), float(rsts),
            float(ports), pkts / win, total_bytes / win, syns / pkts, bpp,
        ])
        labels.append("PortScan")

    # 3. SYNFlood flows
    for _ in range(90):
        pkts = rng.integers(120, 1200)
        bpp = rng.uniform(54, 78)
        total_bytes = pkts * bpp
        syns = int(pkts * rng.uniform(0.85, 1.0))
        acks = rng.integers(0, max(1, int(pkts * 0.08)))
        rsts = rng.integers(0, 10)
        ports = rng.integers(1, 4)
        win = 5.0
        rows.append([
            float(pkts), float(total_bytes), float(syns), float(acks), float(rsts),
            float(ports), pkts / win, total_bytes / win, syns / pkts, bpp,
        ])
        labels.append("SYNFlood")

    # 4. VolumetricFlood flows
    for _ in range(90):
        pkts = rng.integers(400, 3000)
        bpp = rng.uniform(900, 1500)
        total_bytes = pkts * bpp
        syns = rng.integers(0, max(2, int(pkts * 0.1)))
        acks = rng.integers(0, max(2, int(pkts * 0.2)))
        rsts = rng.integers(0, 5)
        ports = rng.integers(1, 5)
        win = 5.0
        rows.append([
            float(pkts), float(total_bytes), float(syns), float(acks), float(rsts),
            float(ports), pkts / win, total_bytes / win, syns / pkts, bpp,
        ])
        labels.append("VolumetricFlood")

    # 5. Anomalous mixed patterns
    for _ in range(60):
        pkts = rng.integers(80, 300)
        bpp = rng.uniform(40, 220)
        total_bytes = pkts * bpp
        syns = int(pkts * rng.uniform(0.3, 0.7))
        acks = int(pkts * rng.uniform(0.1, 0.4))
        rsts = rng.integers(5, 40)
        ports = rng.integers(4, 12)
        win = 5.0
        rows.append([
            float(pkts), float(total_bytes), float(syns), float(acks), float(rsts),
            float(ports), pkts / win, total_bytes / win, syns / pkts, bpp,
        ])
        labels.append("Anomalous")

    return np.asarray(rows, dtype=np.float64), np.asarray(labels)


class HybridMLModels:
    """Manages Isolation Forest (anomaly detection) + Random Forest / XGBoost (classification)."""

    def __init__(
        self,
        isolation_forest_path: str | Path = "models/isolation_forest.pkl",
        classifier_path: str | Path = "models/classifier.pkl",
        classifier_type: str = "random_forest",
        contamination: float = 0.05,
        anomaly_threshold: float = 0.6,
    ) -> None:
        self.isolation_forest_path = Path(isolation_forest_path)
        self.classifier_path = Path(classifier_path)
        self.classifier_type = classifier_type.lower()
        self.contamination = float(contamination)
        self.anomaly_threshold = float(anomaly_threshold)

        self.if_scaler: StandardScaler
        self.isolation_forest: IsolationForest
        self.clf_scaler: StandardScaler
        self.label_encoder: LabelEncoder
        self.classifier: Any

        self._load_or_initialize()

    def _build_classifier(self) -> Tuple[Any, str]:
        if self.classifier_type == "xgboost" and HAS_XGBOOST:
            clf = XGBClassifier(
                n_estimators=120,
                max_depth=5,
                learning_rate=0.1,
                subsample=0.9,
                colsample_bytree=0.9,
                tree_method="hist",
                eval_metric="mlogloss",
                random_state=42,
            )
            return clf, "xgboost"
        clf = RandomForestClassifier(
            n_estimators=120,
            max_depth=10,
            class_weight="balanced",
            random_state=42,
        )
        return clf, "random_forest"

    def _load_or_initialize(self) -> None:
        if self.isolation_forest_path.exists() and self.classifier_path.exists():
            if_bundle = joblib.load(self.isolation_forest_path)
            clf_bundle = joblib.load(self.classifier_path)
            self.if_scaler = if_bundle["scaler"]
            self.isolation_forest = if_bundle["model"]
            self.clf_scaler = clf_bundle["scaler"]
            self.label_encoder = clf_bundle["label_encoder"]
            self.classifier = clf_bundle["model"]
            self.classifier_type = clf_bundle.get("classifier_type", self.classifier_type)
            return

        self.train_baseline()

    def train_baseline(self) -> Dict[str, Any]:
        """Train initial Isolation Forest and Classifier models and save artifacts."""
        X, y = _generate_bootstrap_dataset()
        return self._fit_and_save(X, y, sample_weights=None)

    def _fit_and_save(
        self,
        X: np.ndarray,
        y: np.ndarray,
        sample_weights: Optional[np.ndarray] = None,
    ) -> Dict[str, Any]:
        # Fit Isolation Forest on benign/legitimate flows so normal baselines stay tight
        benign_mask = y == "Benign"
        X_benign = X[benign_mask] if np.any(benign_mask) else X

        self.if_scaler = make_pipeline(FunctionTransformer(np.log1p), StandardScaler())
        X_if_scaled = self.if_scaler.fit_transform(np.clip(X_benign, 0.0, None))
        self.isolation_forest = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=42,
        )
        self.isolation_forest.fit(X_if_scaled)

        # Fit supervised classifier across all known categories
        self.label_encoder = LabelEncoder()
        self.label_encoder.fit(ATTACK_CATEGORIES)
        y_encoded = self.label_encoder.transform(y)

        self.clf_scaler = StandardScaler()
        X_clf_scaled = self.clf_scaler.fit_transform(X)
        self.classifier, actual_type = self._build_classifier()
        self.classifier_type = actual_type

        if sample_weights is not None:
            self.classifier.fit(X_clf_scaled, y_encoded, sample_weight=sample_weights)
        else:
            self.classifier.fit(X_clf_scaled, y_encoded)

        preds = self.classifier.predict(X_clf_scaled)
        acc = float(accuracy_score(y_encoded, preds))

        self.isolation_forest_path.parent.mkdir(parents=True, exist_ok=True)
        self.classifier_path.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(
            {
                "scaler": self.if_scaler,
                "model": self.isolation_forest,
                "feature_names": FEATURE_NAMES,
            },
            self.isolation_forest_path,
        )
        joblib.dump(
            {
                "scaler": self.clf_scaler,
                "label_encoder": self.label_encoder,
                "model": self.classifier,
                "classifier_type": self.classifier_type,
                "feature_names": FEATURE_NAMES,
            },
            self.classifier_path,
        )
        return {"accuracy": acc, "classifier_type": self.classifier_type}

    def score_anomaly(self, features: List[float]) -> Dict[str, Any]:
        """Run Isolation Forest and return normalized suspiciousness signal in [0, 1]."""
        X = np.clip(np.asarray([features], dtype=np.float64), 0.0, None)
        X_scaled = self.if_scaler.transform(X)
        raw_decision = float(self.isolation_forest.decision_function(X_scaled)[0])
        raw_pred = int(self.isolation_forest.predict(X_scaled)[0])  # -1 anomaly, 1 normal

        # Map decision_function (typically ~[-0.3, 0.25]) smoothly to [0, 1] suspiciousness
        anomaly_score = float(np.clip(0.5 - raw_decision * 2.0, 0.0, 1.0))
        is_anomaly = raw_pred == -1 or anomaly_score >= self.anomaly_threshold
        return {
            "anomaly_score": round(anomaly_score, 4),
            "raw_decision": round(raw_decision, 4),
            "is_anomaly": bool(is_anomaly),
        }

    def classify_traffic(self, features: List[float]) -> Dict[str, Any]:
        """Run Random Forest / XGBoost classifier to predict attack category."""
        X = np.asarray([features], dtype=np.float64)
        X_scaled = self.clf_scaler.transform(X)
        probs = self.classifier.predict_proba(X_scaled)[0]

        classes = list(self.label_encoder.classes_)
        prob_map = {str(cls): round(float(p), 4) for cls, p in zip(classes, probs)}
        best_idx = int(np.argmax(probs))
        predicted_category = str(classes[best_idx])
        benign_prob = prob_map.get("Benign", 0.0)
        attack_probability = round(float(max(0.0, 1.0 - benign_prob)), 4)

        return {
            "classifier_type": self.classifier_type,
            "predicted_category": predicted_category,
            "attack_probability": attack_probability,
            "class_probabilities": prob_map,
        }

    def retrain_from_feedback(
        self,
        feedback_records: List[Dict[str, Any]],
        false_positive_weight: float = 2.0,
    ) -> Dict[str, Any]:
        """Retrain Isolation Forest + Classifier incorporating administrator feedback."""
        if not feedback_records:
            return {
                "retrained": False,
                "reason": "No feedback records available",
                "feedback_count": 0,
            }

        baseline_npz = Path("data/processed_baseline.npz")
        if baseline_npz.exists():
            data = np.load(baseline_npz, allow_pickle=False)
            X_base = data["X"].astype(np.float64)
            y_base = data["y"].astype(object)
        else:
            X_base, y_base = _generate_bootstrap_dataset()
        base_weights = np.ones(len(y_base), dtype=np.float64)

        fb_rows: List[List[float]] = []
        fb_labels: List[str] = []
        fb_weights: List[float] = []
        malicious_count = 0
        legitimate_count = 0

        for rec in feedback_records:
            vec = rec.get("feature_vector")
            if not vec or len(vec) != len(FEATURE_NAMES):
                continue

            if rec["label"] == "legitimate":
                legitimate_count += 1
                fb_rows.append([float(v) for v in vec])
                fb_labels.append("Benign")
                fb_weights.append(float(false_positive_weight))
            else:
                malicious_count += 1
                cat = rec.get("attack_category", "Anomalous")
                if cat not in ATTACK_CATEGORIES or cat == "Benign":
                    cat = "Anomalous"
                fb_rows.append([float(v) for v in vec])
                fb_labels.append(cat)
                fb_weights.append(float(max(1.5, false_positive_weight)))

        if not fb_rows:
            return {
                "retrained": False,
                "reason": "No valid feature vectors in feedback",
                "feedback_count": 0,
            }

        X_combined = np.vstack([X_base, np.asarray(fb_rows, dtype=np.float64)])
        y_combined = np.concatenate([y_base, np.asarray(fb_labels)])
        weights_combined = np.concatenate([base_weights, np.asarray(fb_weights, dtype=np.float64)])

        metrics = self._fit_and_save(X_combined, y_combined, sample_weights=weights_combined)
        return {
            "retrained": True,
            "feedback_count": len(fb_rows),
            "malicious_count": malicious_count,
            "legitimate_count": legitimate_count,
            "accuracy": round(metrics["accuracy"], 4),
            "classifier_type": metrics["classifier_type"],
        }
