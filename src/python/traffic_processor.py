"""Unix Domain Socket server and flow event processor connecting C engine to Python intelligence."""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
from pathlib import Path
from typing import Any, Dict, Optional

import jsonschema

from database import FirewallDatabase
from detection import HybridDetectionEngine
from firewall import NftablesFirewall

logger = logging.getLogger("ai_firewall.processor")


class TrafficProcessor:
    """Receives JSONL flow events over a Unix Domain Socket, evaluates them, and enforces policy."""

    def __init__(
        self,
        config: Dict[str, Any],
        db: FirewallDatabase,
        detector: HybridDetectionEngine,
        firewall: NftablesFirewall,
        schema_path: str | Path = "src/common/event_schema.json",
    ) -> None:
        self.config = config
        self.db = db
        self.detector = detector
        self.firewall = firewall
        self.socket_path = Path(
            config.get("engine", {}).get("socket_path", "/tmp/ai_firewall.sock")
        )
        self.schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        self.validator = jsonschema.Draft202012Validator(self.schema)

        self._stop_event = threading.Event()
        self._server_sock: Optional[socket.socket] = None
        self._expiry_thread: Optional[threading.Thread] = None

    def validate_event(self, event: Dict[str, Any]) -> None:
        self.validator.validate(event)

    def process_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Validate one flow event, run 6-layer hybrid detection, enforce policy, and log."""
        self.validate_event(event)
        verdict = self.detector.evaluate(event)

        self.db.record_traffic_event(
            event=event,
            hybrid_score=verdict["hybrid_score"],
            predicted_category=verdict["attack_category"],
        )

        action_taken = "allow"
        alert_id: Optional[int] = None

        if verdict["should_alert"]:
            action_taken = "alert_only"
            if verdict["should_block"]:
                reason = "; ".join(verdict["reasons"][:3]) or verdict["attack_category"]
                fw_res = self.firewall.block_ip(event["src_ip"], reason=reason)
                action_taken = fw_res["action"]

            alert_id = self.db.record_alert(
                event=event,
                attack_category=verdict["attack_category"],
                severity=verdict["severity"],
                confidence=verdict["confidence"],
                hybrid_score=verdict["hybrid_score"],
                detection_layers=verdict["layers"],
                reasons=verdict["reasons"],
                feature_vector=verdict["feature_vector"],
                action_taken=action_taken,
            )

        return {
            "alert_id": alert_id,
            "action_taken": action_taken,
            "verdict": verdict,
        }

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            file_obj = conn.makefile("r", encoding="utf-8", errors="replace")
            for raw_line in file_obj:
                if self._stop_event.is_set():
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    self.process_event(event)
                except (json.JSONDecodeError, jsonschema.ValidationError) as exc:
                    logger.warning("Invalid flow event dropped: %s", exc)
                except Exception as exc:
                    logger.exception("Error processing flow event: %s", exc)

    def _expiry_loop(self) -> None:
        interval = int(
            self.config.get("firewall", {}).get("cleanup_interval_seconds", 15)
        )
        while not self._stop_event.wait(timeout=max(1, interval)):
            try:
                expired = self.firewall.expire_blocks()
                if expired:
                    logger.info("Expired temporary blocks: %s", ", ".join(expired))
            except Exception as exc:
                logger.exception("Error in block expiry loop: %s", exc)

    def start(self) -> None:
        """Start the Unix Domain Socket server and block-expiry worker."""
        if self.socket_path.exists():
            os.unlink(self.socket_path)

        self._server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server_sock.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        self._server_sock.listen(8)
        self._server_sock.settimeout(1.0)

        self._expiry_thread = threading.Thread(target=self._expiry_loop, daemon=True)
        self._expiry_thread.start()

        logger.info("Listening for C engine JSONL events on %s", self.socket_path)
        while not self._stop_event.is_set():
            try:
                conn, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self.socket_path.exists():
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
