"""Tests for 6-layer hybrid detection, ML models, adaptive feedback learning, and socket ingestion."""

from __future__ import annotations

import copy
import json
import socket
import sys
import threading
import time
from pathlib import Path

import jsonschema
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "src" / "python"))

from anomaly_detector import HybridMLModels
from database import FirewallDatabase
from detection import HybridDetectionEngine
from firewall import NftablesFirewall
from traffic_processor import TrafficProcessor


def make_test_config(tmp_path: Path) -> dict:
    cfg = json.loads((ROOT_DIR / "config" / "config.json").read_text(encoding="utf-8"))
    cfg["database"]["path"] = str(tmp_path / "test_firewall.db")
    cfg["models"]["isolation_forest_path"] = str(tmp_path / "isolation_forest.pkl")
    cfg["models"]["classifier_path"] = str(tmp_path / "classifier.pkl")
    cfg["engine"]["socket_path"] = str(tmp_path / "test_fw.sock")
    cfg["detection"]["reputation"]["feed_paths"] = [
        str(ROOT_DIR / "config" / "threat_intel.json")
    ]
    cfg["firewall"]["dry_run"] = True
    return cfg


def base_event(**overrides) -> dict:
    ev = {
        "src_ip": "10.10.1.5",
        "dst_ip": "10.10.1.1",
        "protocol": "TCP",
        "dst_port": 443,
        "packet_count": 20,
        "syn_count": 2,
        "ack_count": 18,
        "rst_count": 0,
        "fin_count": 2,
        "bytes": 14000,
        "unique_dst_ports": 1,
        "window_sec": 5.0,
        "packet_rate": 4.0,
        "byte_rate": 2800.0,
        "syn_rate": 0.4,
        "timestamp": time.time(),
    }
    ev.update(overrides)
    return ev


def test_benign_traffic_is_allowed(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)
    verdict = detector.evaluate(base_event())

    assert verdict["attack_category"] == "Benign"
    assert verdict["should_alert"] is False
    assert verdict["should_block"] is False
    assert verdict["hybrid_score"] < 0.45
    assert set(verdict["layers"].keys()) == {
        "signature",
        "statistical",
        "anomaly",
        "classification",
        "reputation",
        "behavioural",
    }


def test_port_scan_detection(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)
    scan_ev = base_event(
        src_ip="192.168.10.55",
        packet_count=60,
        syn_count=55,
        ack_count=1,
        rst_count=30,
        bytes=3600,
        unique_dst_ports=40,
        packet_rate=12.0,
        byte_rate=720.0,
        syn_rate=11.0,
    )
    verdict = detector.evaluate(scan_ev)

    assert verdict["layers"]["signature"]["triggered"] is True
    assert verdict["attack_category"] == "PortScan"
    assert verdict["should_alert"] is True
    assert verdict["should_block"] is True


def test_syn_flood_detection(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)
    syn_ev = base_event(
        src_ip="192.168.10.77",
        dst_port=80,
        packet_count=700,
        syn_count=680,
        ack_count=4,
        bytes=44800,
        unique_dst_ports=1,
        packet_rate=140.0,
        byte_rate=8960.0,
        syn_rate=136.0,
    )
    verdict = detector.evaluate(syn_ev)

    assert verdict["layers"]["signature"]["triggered"] is True
    assert verdict["layers"]["statistical"]["triggered"] is True
    assert verdict["attack_category"] == "SYNFlood"
    assert verdict["should_alert"] is True
    assert verdict["should_block"] is True


def test_high_rate_udp_is_classified_as_volumetric_flood(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)
    udp_event = base_event(
        src_ip="192.168.10.88",
        protocol="UDP",
        packet_count=21000,
        syn_count=0,
        ack_count=0,
        bytes=31_250_000,
        packet_rate=4200.0,
        byte_rate=6_250_000.0,
        syn_rate=0.0,
    )

    verdict = detector.evaluate(udp_event)

    assert verdict["layers"]["signature"]["triggered"] is True
    assert verdict["attack_category"] == "VolumetricFlood"
    assert verdict["should_alert"] is True


def test_udp_below_volume_threshold_does_not_match_signature(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)

    verdict = detector.evaluate(
        base_event(
            protocol="UDP",
            syn_count=0,
            ack_count=0,
            bytes=2_000_000,
            byte_rate=400_000.0,
            syn_rate=0.0,
        )
    )

    assert verdict["layers"]["signature"]["triggered"] is False


def test_reputation_threat_intel_match(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)

    ip_hit = detector.evaluate(base_event(src_ip="198.51.100.42"))
    cidr_hit = detector.evaluate(base_event(src_ip="192.0.2.99"))

    assert ip_hit["layers"]["reputation"]["matched"] is True
    assert ip_hit["should_alert"] is True
    assert cidr_hit["layers"]["reputation"]["matched"] is True
    assert cidr_hit["should_alert"] is True


def test_behavioural_timeseries_sustained_detection(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)

    # First two windows build baseline
    for i in range(2):
        detector.evaluate(base_event(src_ip="10.20.30.40", packet_count=15, packet_rate=3.0, timestamp=1000 + i * 5))

    # Subsequent sustained suspicious high-rate windows trigger behavioural layer
    last_verdict = None
    for i in range(3):
        last_verdict = detector.evaluate(
            base_event(
                src_ip="10.20.30.40",
                packet_count=600,
                syn_count=10,
                ack_count=580,
                bytes=90000,
                packet_rate=120.0,
                byte_rate=18000.0,
                timestamp=1010 + i * 5,
            )
        )

    assert last_verdict is not None
    assert last_verdict["layers"]["behavioural"]["triggered"] is True
    assert last_verdict["layers"]["behavioural"]["sustained_windows"] >= 3


def test_isolation_forest_alone_never_auto_blocks(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    detector = HybridDetectionEngine(cfg)

    # Force a clean baseline where only Isolation Forest flags anomaly
    detector.ml_models.score_anomaly = lambda _f: {
        "anomaly_score": 0.95,
        "raw_decision": -0.25,
        "is_anomaly": True,
    }
    detector.ml_models.classify_traffic = lambda _f: {
        "classifier_type": "random_forest",
        "predicted_category": "Benign",
        "attack_probability": 0.05,
        "class_probabilities": {"Benign": 0.95},
    }

    verdict = detector.evaluate(base_event(src_ip="10.0.0.88"))
    assert verdict["layers"]["anomaly"]["is_anomaly"] is True
    assert verdict["should_block"] is False


def test_adaptive_feedback_and_retraining(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    db = FirewallDatabase(cfg["database"]["path"])
    ml = HybridMLModels(
        isolation_forest_path=cfg["models"]["isolation_forest_path"],
        classifier_path=cfg["models"]["classifier_path"],
    )
    detector = HybridDetectionEngine(cfg, ml_models=ml)
    fw = NftablesFirewall(cfg, db=db)
    proc = TrafficProcessor(
        cfg,
        db=db,
        detector=detector,
        firewall=fw,
        schema_path=ROOT_DIR / "src" / "common" / "event_schema.json",
    )

    # Generate an alert on borderline/bursty legitimate-like flow + a confirmed port scan
    burst_res = proc.process_event(
        base_event(
            src_ip="10.55.0.10",
            packet_count=550,
            syn_count=20,
            ack_count=520,
            bytes=600000,
            unique_dst_ports=12,
            packet_rate=110.0,
            byte_rate=120000.0,
        )
    )
    scan_res = proc.process_event(
        base_event(
            src_ip="192.168.99.5",
            packet_count=70,
            syn_count=65,
            ack_count=1,
            bytes=4200,
            unique_dst_ports=45,
            packet_rate=14.0,
            byte_rate=840.0,
            syn_rate=13.0,
        )
    )

    assert burst_res["alert_id"] is not None
    assert scan_res["alert_id"] is not None

    # Admin marks burst_res as legitimate (false positive) and scan_res as malicious
    db.submit_feedback(burst_res["alert_id"], label="legitimate", notes="Internal backup job")
    db.submit_feedback(
        scan_res["alert_id"], label="malicious", attack_category="PortScan", notes="Confirmed scan"
    )

    records = db.get_feedback_records(include_used=False)
    assert len(records) == 2

    retrain_res = ml.retrain_from_feedback(records, false_positive_weight=2.0)
    assert retrain_res["retrained"] is True
    assert retrain_res["legitimate_count"] == 1
    assert retrain_res["malicious_count"] == 1

    db.mark_feedback_used([r["id"] for r in records])
    assert len(db.get_feedback_records(include_used=False)) == 0
    db.close()


def test_unix_socket_jsonl_ingestion_and_schema_validation(tmp_path: Path) -> None:
    cfg = make_test_config(tmp_path)
    db = FirewallDatabase(cfg["database"]["path"])
    detector = HybridDetectionEngine(cfg)
    fw = NftablesFirewall(cfg, db=db)
    proc = TrafficProcessor(
        cfg,
        db=db,
        detector=detector,
        firewall=fw,
        schema_path=ROOT_DIR / "src" / "common" / "event_schema.json",
    )

    with pytest.raises(jsonschema.ValidationError):
        proc.validate_event({"src_ip": "not-an-ip"})

    server_thread = threading.Thread(target=proc.start, daemon=True)
    server_thread.start()

    sock_path = Path(cfg["engine"]["socket_path"])
    deadline = time.time() + 3.0
    while not sock_path.exists() and time.time() < deadline:
        time.sleep(0.05)
    assert sock_path.exists()

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(str(sock_path))
        payload = json.dumps(base_event(src_ip="198.51.100.42")) + "\n"
        client.sendall(payload.encode("utf-8"))

    time.sleep(0.3)
    proc.stop()
    server_thread.join(timeout=2.0)

    assert len(db.get_recent_traffic()) == 1
    assert len(db.get_alerts()) == 1
    db.close()
