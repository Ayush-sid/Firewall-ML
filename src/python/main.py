"""Application entry point coordinating the Python intelligence engine."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path
from typing import Any, Dict

# Ensure src/python is on sys.path regardless of CWD
PYTHON_DIR = Path(__file__).resolve().parent
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from anomaly_detector import HybridMLModels
from database import FirewallDatabase
from detection import HybridDetectionEngine
from firewall import NftablesFirewall
from traffic_processor import TrafficProcessor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ai_firewall.main")


def load_config(config_path: str | Path) -> Dict[str, Any]:
    return json.loads(Path(config_path).read_text(encoding="utf-8"))


def run_demo_traffic(processor: TrafficProcessor) -> None:
    """Inject controlled synthetic test flows to exercise all detection layers."""
    now = time.time()
    demo_events = [
        # Normal web traffic
        {
            "src_ip": "10.0.0.15",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "dst_port": 443,
            "packet_count": 24,
            "syn_count": 2,
            "ack_count": 20,
            "rst_count": 0,
            "fin_count": 2,
            "bytes": 18400,
            "unique_dst_ports": 1,
            "window_sec": 5.0,
            "packet_rate": 4.8,
            "byte_rate": 3680.0,
            "syn_rate": 0.4,
            "timestamp": now,
        },
        # Port scan
        {
            "src_ip": "192.168.50.99",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "dst_port": 8080,
            "packet_count": 48,
            "syn_count": 45,
            "ack_count": 1,
            "rst_count": 30,
            "fin_count": 0,
            "bytes": 2880,
            "unique_dst_ports": 35,
            "window_sec": 5.0,
            "packet_rate": 9.6,
            "byte_rate": 576.0,
            "syn_rate": 9.0,
            "timestamp": now + 1,
        },
        # SYN flood
        {
            "src_ip": "192.168.50.200",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "dst_port": 80,
            "packet_count": 650,
            "syn_count": 630,
            "ack_count": 5,
            "rst_count": 0,
            "fin_count": 0,
            "bytes": 41600,
            "unique_dst_ports": 1,
            "window_sec": 5.0,
            "packet_rate": 130.0,
            "byte_rate": 8320.0,
            "syn_rate": 126.0,
            "timestamp": now + 2,
        },
        # Threat intelligence known bad IP
        {
            "src_ip": "198.51.100.42",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "dst_port": 22,
            "packet_count": 30,
            "syn_count": 25,
            "ack_count": 2,
            "rst_count": 10,
            "fin_count": 0,
            "bytes": 1920,
            "unique_dst_ports": 15,
            "window_sec": 5.0,
            "packet_rate": 6.0,
            "byte_rate": 384.0,
            "syn_rate": 5.0,
            "timestamp": now + 3,
        },
    ]

    for ev in demo_events:
        res = processor.process_event(ev)
        v = res["verdict"]
        logger.info(
            "Demo flow %s -> %s | category=%s score=%.2f alert=%s action=%s",
            ev["src_ip"],
            ev["dst_ip"],
            v["attack_category"],
            v["hybrid_score"],
            v["should_alert"],
            res["action_taken"],
        )


def run_adaptive_retrain(config: Dict[str, Any], db: FirewallDatabase, ml: HybridMLModels) -> None:
    records = db.get_feedback_records(include_used=True)
    fp_weight = float(config.get("adaptive_learning", {}).get("false_positive_weight", 2.0))
    result = ml.retrain_from_feedback(records, false_positive_weight=fp_weight)
    if result.get("retrained"):
        db.mark_feedback_used([r["id"] for r in records])
        db.record_retraining_run(
            feedback_count=result["feedback_count"],
            malicious_count=result["malicious_count"],
            legitimate_count=result["legitimate_count"],
            classifier_type=result["classifier_type"],
            accuracy_score=result["accuracy"],
            notes="CLI adaptive retrain",
        )
    logger.info("Adaptive retrain result: %s", result)


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-Based Network Firewall Python Engine")
    parser.add_argument("--config", default="config/config.json", help="Path to config.json")
    parser.add_argument("--demo", action="store_true", help="Run controlled demo events and exit")
    parser.add_argument("--retrain", action="store_true", help="Retrain models from stored feedback and exit")
    args = parser.parse_args()

    config = load_config(args.config)
    db_path = config.get("database", {}).get("path", "data/firewall.db")
    model_cfg = config.get("models", {})

    db = FirewallDatabase(db_path)
    ml_models = HybridMLModels(
        isolation_forest_path=model_cfg.get("isolation_forest_path", "models/isolation_forest.pkl"),
        classifier_path=model_cfg.get("classifier_path", "models/classifier.pkl"),
        classifier_type=model_cfg.get("classifier_type", "random_forest"),
        contamination=model_cfg.get("contamination", 0.05),
        anomaly_threshold=model_cfg.get("anomaly_threshold", 0.6),
    )

    if args.retrain:
        run_adaptive_retrain(config, db, ml_models)
        db.close()
        return 0

    detector = HybridDetectionEngine(config, ml_models=ml_models)
    firewall = NftablesFirewall(config, db=db)
    processor = TrafficProcessor(config, db=db, detector=detector, firewall=firewall)

    if args.demo:
        run_demo_traffic(processor)
        db.close()
        return 0

    def handle_sig(signum: int, _frame: Any) -> None:
        logger.info("Received signal %d, shutting down...", signum)
        processor.stop()

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    try:
        processor.start()
    finally:
        processor.stop()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
