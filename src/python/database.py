"""SQLite storage layer for traffic summaries, alerts, firewall actions, and admin feedback."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class FirewallDatabase:
    """Thread-safe SQLite repository for firewall telemetry and adaptive feedback."""

    def __init__(self, db_path: str | Path = "data/firewall.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS traffic_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    packet_count INTEGER NOT NULL,
                    syn_count INTEGER NOT NULL,
                    ack_count INTEGER NOT NULL DEFAULT 0,
                    rst_count INTEGER NOT NULL DEFAULT 0,
                    fin_count INTEGER NOT NULL DEFAULT 0,
                    bytes INTEGER NOT NULL,
                    unique_dst_ports INTEGER NOT NULL DEFAULT 1,
                    packet_rate REAL NOT NULL DEFAULT 0.0,
                    byte_rate REAL NOT NULL DEFAULT 0.0,
                    syn_rate REAL NOT NULL DEFAULT 0.0,
                    hybrid_score REAL NOT NULL DEFAULT 0.0,
                    predicted_category TEXT NOT NULL DEFAULT 'Benign'
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    attack_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    hybrid_score REAL NOT NULL,
                    detection_layers_json TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    feature_vector_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    action_taken TEXT NOT NULL DEFAULT 'alert_only'
                );

                CREATE TABLE IF NOT EXISTS firewall_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    expires_at REAL,
                    success INTEGER NOT NULL DEFAULT 1,
                    details TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    alert_id INTEGER NOT NULL,
                    src_ip TEXT NOT NULL,
                    label TEXT NOT NULL CHECK(label IN ('malicious', 'legitimate')),
                    attack_category TEXT NOT NULL,
                    reviewer TEXT NOT NULL DEFAULT 'admin',
                    notes TEXT NOT NULL DEFAULT '',
                    feature_vector_json TEXT NOT NULL,
                    used_for_training INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS model_retraining_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    feedback_count INTEGER NOT NULL,
                    malicious_count INTEGER NOT NULL,
                    legitimate_count INTEGER NOT NULL,
                    classifier_type TEXT NOT NULL,
                    accuracy_score REAL NOT NULL,
                    notes TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_traffic_created ON traffic_events(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
                CREATE INDEX IF NOT EXISTS idx_fw_created ON firewall_events(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_feedback_used ON feedback(used_for_training);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record_traffic_event(
        self,
        event: Dict[str, Any],
        hybrid_score: float = 0.0,
        predicted_category: str = "Benign",
    ) -> int:
        now = float(event.get("timestamp") or time.time())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO traffic_events (
                    created_at, src_ip, dst_ip, protocol, dst_port,
                    packet_count, syn_count, ack_count, rst_count, fin_count,
                    bytes, unique_dst_ports, packet_rate, byte_rate, syn_rate,
                    hybrid_score, predicted_category
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    event["src_ip"],
                    event["dst_ip"],
                    event["protocol"],
                    int(event["dst_port"]),
                    int(event["packet_count"]),
                    int(event["syn_count"]),
                    int(event.get("ack_count", 0)),
                    int(event.get("rst_count", 0)),
                    int(event.get("fin_count", 0)),
                    int(event["bytes"]),
                    int(event.get("unique_dst_ports", 1)),
                    float(event.get("packet_rate", 0.0)),
                    float(event.get("byte_rate", 0.0)),
                    float(event.get("syn_rate", 0.0)),
                    float(hybrid_score),
                    predicted_category,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def record_alert(
        self,
        event: Dict[str, Any],
        attack_category: str,
        severity: str,
        confidence: float,
        hybrid_score: float,
        detection_layers: Dict[str, Any],
        reasons: List[str],
        feature_vector: List[float],
        action_taken: str,
    ) -> int:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    created_at, src_ip, dst_ip, protocol, dst_port,
                    attack_category, severity, confidence, hybrid_score,
                    detection_layers_json, reasons_json, feature_vector_json,
                    status, action_taken
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    now,
                    event["src_ip"],
                    event["dst_ip"],
                    event["protocol"],
                    int(event["dst_port"]),
                    attack_category,
                    severity,
                    float(confidence),
                    float(hybrid_score),
                    json.dumps(detection_layers),
                    json.dumps(reasons),
                    json.dumps(feature_vector),
                    action_taken,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def record_firewall_event(
        self,
        src_ip: str,
        action: str,
        reason: str,
        expires_at: Optional[float] = None,
        success: bool = True,
        details: str = "",
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO firewall_events (
                    created_at, src_ip, action, reason, expires_at, success, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    src_ip,
                    action,
                    reason,
                    expires_at,
                    1 if success else 0,
                    details,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def submit_feedback(
        self,
        alert_id: int,
        label: str,
        attack_category: Optional[str] = None,
        reviewer: str = "admin",
        notes: str = "",
    ) -> int:
        """Store administrator feedback for an alert and update alert status."""
        if label not in ("malicious", "legitimate"):
            raise ValueError("label must be 'malicious' or 'legitimate'")

        with self._lock:
            row = self._conn.execute(
                "SELECT id, src_ip, attack_category, feature_vector_json FROM alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Alert {alert_id} not found")

            resolved_category = (
                "Benign"
                if label == "legitimate"
                else (attack_category or row["attack_category"] or "Anomalous")
            )
            new_status = "false_positive" if label == "legitimate" else "confirmed_malicious"

            cur = self._conn.execute(
                """
                INSERT INTO feedback (
                    created_at, alert_id, src_ip, label, attack_category,
                    reviewer, notes, feature_vector_json, used_for_training
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    time.time(),
                    alert_id,
                    row["src_ip"],
                    label,
                    resolved_category,
                    reviewer,
                    notes,
                    row["feature_vector_json"],
                ),
            )
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (new_status, alert_id),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_feedback_records(self, include_used: bool = True) -> List[Dict[str, Any]]:
        query = "SELECT * FROM feedback"
        if not include_used:
            query += " WHERE used_for_training = 0"
        query += " ORDER BY created_at ASC"
        with self._lock:
            rows = self._conn.execute(query).fetchall()
        results: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["feature_vector"] = json.loads(item["feature_vector_json"])
            results.append(item)
        return results

    def mark_feedback_used(self, feedback_ids: List[int]) -> None:
        if not feedback_ids:
            return
        placeholders = ",".join("?" for _ in feedback_ids)
        with self._lock:
            self._conn.execute(
                f"UPDATE feedback SET used_for_training = 1 WHERE id IN ({placeholders})",
                feedback_ids,
            )
            self._conn.commit()

    def record_retraining_run(
        self,
        feedback_count: int,
        malicious_count: int,
        legitimate_count: int,
        classifier_type: str,
        accuracy_score: float,
        notes: str = "",
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO model_retraining_runs (
                    created_at, feedback_count, malicious_count, legitimate_count,
                    classifier_type, accuracy_score, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    feedback_count,
                    malicious_count,
                    legitimate_count,
                    classifier_type,
                    float(accuracy_score),
                    notes,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_recent_traffic(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM traffic_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_alerts(
        self, status: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM alerts"
        params: List[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(query, params).fetchall()

        alerts: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["detection_layers"] = json.loads(item["detection_layers_json"])
            item["reasons"] = json.loads(item["reasons_json"])
            item["feature_vector"] = json.loads(item["feature_vector_json"])
            alerts.append(item)
        return alerts

    def get_firewall_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM firewall_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_retraining_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM model_retraining_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_summary_metrics(self) -> Dict[str, Any]:
        with self._lock:
            total_flows = self._conn.execute(
                "SELECT COUNT(*) FROM traffic_events"
            ).fetchone()[0]
            total_packets = self._conn.execute(
                "SELECT COALESCE(SUM(packet_count), 0) FROM traffic_events"
            ).fetchone()[0]
            total_bytes = self._conn.execute(
                "SELECT COALESCE(SUM(bytes), 0) FROM traffic_events"
            ).fetchone()[0]
            open_alerts = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'open'"
            ).fetchone()[0]
            false_positives = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'false_positive'"
            ).fetchone()[0]
            confirmed_malicious = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'confirmed_malicious'"
            ).fetchone()[0]
            pending_feedback = self._conn.execute(
                "SELECT COUNT(*) FROM feedback WHERE used_for_training = 0"
            ).fetchone()[0]
        return {
            "total_flows": int(total_flows),
            "total_packets": int(total_packets),
            "total_bytes": int(total_bytes),
            "open_alerts": int(open_alerts),
            "false_positives": int(false_positives),
            "confirmed_malicious": int(confirmed_malicious),
            "pending_feedback": int(pending_feedback),
        }
