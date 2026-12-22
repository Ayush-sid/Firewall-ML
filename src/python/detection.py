"""6-layer Hybrid Detection Engine:
1. Signature detection (Python rules)
2. Statistical detection (Thresholds + rolling z-score)
3. Anomaly detection (Isolation Forest)
4. Classification (Random Forest / XGBoost)
5. Reputation analysis (Threat intelligence feeds)
6. Behavioural analysis (Per-source time-series analysis)
"""

from __future__ import annotations

import ipaddress
import json
import math
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from anomaly_detector import HybridMLModels, extract_features


class ThreatIntelFeed:
    """Loads and matches IP/CIDR threat intelligence indicators."""

    def __init__(self, reputation_cfg: Dict[str, Any]) -> None:
        self.ip_map: Dict[str, Dict[str, Any]] = {}
        self.cidr_list: List[Tuple[ipaddress.IPv4Network, Dict[str, Any]]] = []
        self._load(reputation_cfg)

    def _load(self, cfg: Dict[str, Any]) -> None:
        for ip_str in cfg.get("blocked_ips", []):
            self.ip_map[ip_str] = {
                "indicator": ip_str,
                "category": "ThreatIntelIP",
                "source": "config",
                "confidence": 0.9,
            }

        for cidr_str in cfg.get("blocked_cidrs", []):
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    self.cidr_list.append(
                        (
                            net,
                            {
                                "indicator": cidr_str,
                                "category": "ThreatIntelCIDR",
                                "source": "config",
                                "confidence": 0.85,
                            },
                        )
                    )
            except ValueError:
                continue

        for feed_path in cfg.get("feed_paths", []):
            path = Path(feed_path)
            if not path.exists():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue

            for entry in data.get("indicators", []):
                ind = entry.get("indicator", "")
                ind_type = entry.get("type", "ip")
                meta = {
                    "indicator": ind,
                    "category": entry.get("category", "ThreatIntel"),
                    "source": entry.get("source", str(path)),
                    "confidence": float(entry.get("confidence", 0.9)),
                }
                if ind_type == "ip":
                    self.ip_map[ind] = meta
                elif ind_type == "cidr":
                    try:
                        net = ipaddress.ip_network(ind, strict=False)
                        if isinstance(net, ipaddress.IPv4Network):
                            self.cidr_list.append((net, meta))
                    except ValueError:
                        continue

    def lookup(self, ip_str: str) -> Optional[Dict[str, Any]]:
        if ip_str in self.ip_map:
            return self.ip_map[ip_str]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        if not isinstance(addr, ipaddress.IPv4Address):
            return None
        for net, meta in self.cidr_list:
            if addr in net:
                return meta
        return None


class HybridDetectionEngine:
    """Combines 6 complementary detection layers into a unified threat assessment."""

    def __init__(
        self,
        config: Dict[str, Any],
        ml_models: Optional[HybridMLModels] = None,
    ) -> None:
        self.config = config
        det_cfg = config.get("detection", {})
        self.sig_cfg = det_cfg.get("signature", {})
        self.stat_cfg = det_cfg.get("statistical", {})
        self.rep_cfg = det_cfg.get("reputation", {})
        self.beh_cfg = det_cfg.get("behavioural", {})
        self.hybrid_cfg = det_cfg.get("hybrid", {})

        model_cfg = config.get("models", {})
        self.ml_models = ml_models or HybridMLModels(
            isolation_forest_path=model_cfg.get(
                "isolation_forest_path", "models/isolation_forest.pkl"
            ),
            classifier_path=model_cfg.get("classifier_path", "models/classifier.pkl"),
            classifier_type=model_cfg.get("classifier_type", "random_forest"),
            contamination=model_cfg.get("contamination", 0.05),
            anomaly_threshold=model_cfg.get("anomaly_threshold", 0.6),
        )

        self.threat_intel = ThreatIntelFeed(self.rep_cfg)

        # Rolling statistical baselines for packet_rate & byte_rate
        self._pkt_rate_history: Deque[float] = deque(maxlen=200)
        self._byte_rate_history: Deque[float] = deque(maxlen=200)

        # Per-source time-series history for behavioural analysis
        hist_len = int(self.beh_cfg.get("history_window_size", 12))
        self._src_timeseries: Dict[str, Deque[Dict[str, Any]]] = defaultdict(
            lambda: deque(maxlen=hist_len)
        )

    def _run_signature_detection(self, event: Dict[str, Any]) -> Dict[str, Any]:
        protocol = event.get("protocol", "OTHER")
        pkt_count = int(event.get("packet_count", 0))
        syn_count = int(event.get("syn_count", 0))
        ack_count = int(event.get("ack_count", 0))
        unique_ports = int(event.get("unique_dst_ports", 1))

        port_scan_thresh = int(self.sig_cfg.get("port_scan_unique_ports_threshold", 10))
        syn_thresh = int(self.sig_cfg.get("syn_flood_syn_threshold", 50))
        syn_ack_max = float(self.sig_cfg.get("syn_flood_ack_ratio_max", 0.25))
        icmp_thresh = int(self.sig_cfg.get("icmp_flood_packet_threshold", 150))
        udp_byte_rate_thresh = float(
            self.sig_cfg.get("udp_volumetric_byte_rate_threshold", 500000.0)
        )

        matched_rules: List[str] = []
        category = "Benign"
        score = 0.0

        if unique_ports >= port_scan_thresh:
            matched_rules.append(
                f"PortScan signature: {unique_ports} unique dst ports >= {port_scan_thresh}"
            )
            category = "PortScan"
            score = max(score, min(1.0, 0.75 + 0.02 * (unique_ports - port_scan_thresh)))

        if protocol == "TCP" and syn_count >= syn_thresh:
            ack_ratio = ack_count / max(syn_count, 1)
            if ack_ratio <= syn_ack_max:
                matched_rules.append(
                    f"SYNFlood signature: {syn_count} SYNs with ACK/SYN ratio {ack_ratio:.2f}"
                )
                if category == "Benign":
                    category = "SYNFlood"
                score = max(score, min(1.0, 0.8 + 0.002 * (syn_count - syn_thresh)))

        if protocol == "UDP":
            win_sec = max(float(event.get("window_sec", 5.0)), 0.1)
            byte_rate = float(event.get("byte_rate", float(event["bytes"]) / win_sec))
            if byte_rate >= udp_byte_rate_thresh:
                matched_rules.append(
                    f"UDP volumetric signature: byte rate {byte_rate:.0f} B/s "
                    f">= {udp_byte_rate_thresh:.0f} B/s"
                )
                if category == "Benign":
                    category = "VolumetricFlood"
                score = max(
                    score,
                    min(1.0, 0.75 + 0.02 * (byte_rate / udp_byte_rate_thresh - 1.0)),
                )

        if protocol == "ICMP" and pkt_count >= icmp_thresh:
            matched_rules.append(
                f"ICMPFlood signature: {pkt_count} ICMP packets >= {icmp_thresh}"
            )
            if category == "Benign":
                category = "VolumetricFlood"
            score = max(score, min(1.0, 0.75 + 0.001 * (pkt_count - icmp_thresh)))

        return {
            "score": round(score, 4),
            "triggered": len(matched_rules) > 0,
            "category": category,
            "matched_rules": matched_rules,
        }

    @staticmethod
    def _zscore(value: float, history: Deque[float]) -> float:
        if len(history) < 2:
            return 0.0
        mean = sum(history) / len(history)
        var = sum((x - mean) ** 2 for x in history) / len(history)
        std = math.sqrt(var)
        if std < 1e-6:
            return 0.0 if abs(value - mean) < 1e-6 else 5.0
        return (value - mean) / std

    def _run_statistical_detection(self, event: Dict[str, Any]) -> Dict[str, Any]:
        win_sec = max(float(event.get("window_sec", 5.0)), 0.1)
        pkt_rate = float(event.get("packet_rate", float(event["packet_count"]) / win_sec))
        byte_rate = float(event.get("byte_rate", float(event["bytes"]) / win_sec))
        syn_rate = float(event.get("syn_rate", float(event["syn_count"]) / win_sec))

        pkt_rate_thresh = float(self.stat_cfg.get("packet_rate_threshold", 100.0))
        byte_rate_thresh = float(self.stat_cfg.get("byte_rate_threshold", 500000.0))
        syn_rate_thresh = float(self.stat_cfg.get("syn_rate_threshold", 40.0))
        z_thresh = float(self.stat_cfg.get("zscore_threshold", 3.0))
        min_samples = int(self.stat_cfg.get("min_baseline_samples", 10))

        reasons: List[str] = []
        sub_scores: List[float] = []

        if pkt_rate >= pkt_rate_thresh:
            reasons.append(f"High packet rate {pkt_rate:.1f}/s >= {pkt_rate_thresh:.1f}/s")
            sub_scores.append(min(1.0, 0.5 + 0.25 * (pkt_rate / pkt_rate_thresh - 1.0)))

        if byte_rate >= byte_rate_thresh:
            reasons.append(f"High byte rate {byte_rate:.0f} B/s >= {byte_rate_thresh:.0f} B/s")
            sub_scores.append(min(1.0, 0.5 + 0.25 * (byte_rate / byte_rate_thresh - 1.0)))

        if syn_rate >= syn_rate_thresh:
            reasons.append(f"High SYN rate {syn_rate:.1f}/s >= {syn_rate_thresh:.1f}/s")
            sub_scores.append(min(1.0, 0.55 + 0.25 * (syn_rate / syn_rate_thresh - 1.0)))

        pkt_z = 0.0
        byte_z = 0.0
        if len(self._pkt_rate_history) >= min_samples:
            pkt_z = self._zscore(pkt_rate, self._pkt_rate_history)
            byte_z = self._zscore(byte_rate, self._byte_rate_history)
            if pkt_z >= z_thresh:
                reasons.append(f"Packet rate z-score {pkt_z:.2f} >= {z_thresh:.1f}")
                sub_scores.append(min(1.0, pkt_z / (z_thresh * 2.0)))
            if byte_z >= z_thresh:
                reasons.append(f"Byte rate z-score {byte_z:.2f} >= {z_thresh:.1f}")
                sub_scores.append(min(1.0, byte_z / (z_thresh * 2.0)))

        # Update rolling baseline only with non-extreme samples to avoid poisoning
        if not reasons:
            self._pkt_rate_history.append(pkt_rate)
            self._byte_rate_history.append(byte_rate)

        score = max(sub_scores) if sub_scores else 0.0
        return {
            "score": round(score, 4),
            "triggered": len(reasons) > 0,
            "reasons": reasons,
            "zscores": {"packet_rate_z": round(pkt_z, 2), "byte_rate_z": round(byte_z, 2)},
        }

    def _run_reputation_analysis(self, event: Dict[str, Any]) -> Dict[str, Any]:
        src_ip = event["src_ip"]
        match = self.threat_intel.lookup(src_ip)
        if match is None:
            return {"score": 0.0, "matched": False, "details": None}
        return {
            "score": round(float(match["confidence"]), 4),
            "matched": True,
            "details": match,
        }

    def _run_behavioural_analysis(
        self,
        event: Dict[str, Any],
        preliminary_suspicious: bool,
    ) -> Dict[str, Any]:
        src_ip = event["src_ip"]
        win_sec = max(float(event.get("window_sec", 5.0)), 0.1)
        pkt_rate = float(event.get("packet_rate", float(event["packet_count"]) / win_sec))
        unique_ports = int(event.get("unique_dst_ports", 1))
        ts = float(event.get("timestamp") or time.time())

        history = self._src_timeseries[src_ip]
        sustained_thresh = int(self.beh_cfg.get("sustained_alert_windows", 3))
        spike_mult = float(self.beh_cfg.get("rate_spike_multiplier", 2.5))
        port_growth_thresh = int(self.beh_cfg.get("port_growth_threshold", 8))

        reasons: List[str] = []
        score = 0.0
        spike_ratio = 1.0

        if len(history) >= 2:
            past_rates = [item["packet_rate"] for item in history]
            avg_rate = max(sum(past_rates) / len(past_rates), 1.0)
            spike_ratio = pkt_rate / avg_rate
            if spike_ratio >= spike_mult and pkt_rate > 20.0:
                reasons.append(
                    f"Temporal rate spike {spike_ratio:.2f}x over source baseline"
                )
                score = max(score, min(1.0, 0.55 + 0.1 * (spike_ratio - spike_mult)))

        sustained_count = sum(1 for item in history if item["suspicious"]) + (
            1 if preliminary_suspicious else 0
        )
        if sustained_count >= sustained_thresh:
            reasons.append(
                f"Sustained suspicious behaviour across {sustained_count} time windows"
            )
            score = max(score, min(1.0, 0.65 + 0.08 * (sustained_count - sustained_thresh)))

        recent_ports = sum(item["unique_dst_ports"] for item in history) + unique_ports
        if len(history) >= 1 and recent_ports >= port_growth_thresh and unique_ports >= 3:
            reasons.append(
                f"Progressive port-probing across windows ({recent_ports} port hits)"
            )
            score = max(score, 0.6)

        history.append(
            {
                "timestamp": ts,
                "packet_rate": pkt_rate,
                "unique_dst_ports": unique_ports,
                "suspicious": preliminary_suspicious,
            }
        )

        return {
            "score": round(score, 4),
            "triggered": len(reasons) > 0,
            "sustained_windows": sustained_count,
            "rate_spike_ratio": round(spike_ratio, 2),
            "reasons": reasons,
        }

    def evaluate(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Run all 6 detection layers and aggregate into an explainable verdict."""
        features = extract_features(event)

        sig = self._run_signature_detection(event)
        stat = self._run_statistical_detection(event)
        anom = self.ml_models.score_anomaly(features)
        clf = self.ml_models.classify_traffic(features)
        rep = self._run_reputation_analysis(event)

        prelim_suspicious = (
            sig["triggered"]
            or stat["triggered"]
            or rep["matched"]
            or (clf["predicted_category"] != "Benign" and clf["attack_probability"] >= 0.6)
        )
        beh = self._run_behavioural_analysis(event, prelim_suspicious)

        weights = self.hybrid_cfg.get("weights", {})
        w_sig = float(weights.get("signature", 0.25))
        w_stat = float(weights.get("statistical", 0.15))
        w_anom = float(weights.get("anomaly", 0.15))
        w_clf = float(weights.get("classification", 0.20))
        w_rep = float(weights.get("reputation", 0.15))
        w_beh = float(weights.get("behavioural", 0.10))

        weighted_score = (
            w_sig * sig["score"]
            + w_stat * stat["score"]
            + w_anom * anom["anomaly_score"]
            + w_clf * clf["attack_probability"]
            + w_rep * rep["score"]
            + w_beh * beh["score"]
        )

        # Ensure high-confidence deterministic detections (signatures / threat intel)
        # cannot be masked if other layers are neutral.
        corroborated_peak = 0.0
        if sig["triggered"]:
            corroborated_peak = max(corroborated_peak, 0.72 * sig["score"])
        if rep["matched"]:
            corroborated_peak = max(corroborated_peak, 0.80 * rep["score"])
        if sig["triggered"] and clf["predicted_category"] != "Benign":
            corroborated_peak = max(corroborated_peak, 0.85)

        hybrid_score = round(min(1.0, max(weighted_score, corroborated_peak)), 4)

        alert_thresh = float(self.hybrid_cfg.get("alert_score_threshold", 0.45))
        block_thresh = float(self.hybrid_cfg.get("block_score_threshold", 0.75))

        # Safety rule from spec: Isolation Forest anomaly is a suspiciousness signal,
        # never standalone proof for auto-blocking.
        has_non_anomaly_corroboration = (
            sig["triggered"]
            or stat["triggered"]
            or rep["matched"]
            or beh["triggered"]
            or (clf["predicted_category"] != "Benign" and clf["attack_probability"] >= 0.7)
        )

        should_alert = hybrid_score >= alert_thresh or sig["triggered"] or rep["matched"]
        should_block = (
            hybrid_score >= block_thresh and has_non_anomaly_corroboration
        ) or (rep["matched"] and sig["triggered"])

        # Resolve primary attack category
        if sig["triggered"]:
            attack_category = sig["category"]
        elif rep["matched"] and rep["details"]:
            attack_category = rep["details"]["category"]
        elif clf["predicted_category"] != "Benign" and clf["attack_probability"] >= 0.55:
            attack_category = clf["predicted_category"]
        elif anom["is_anomaly"] or stat["triggered"] or beh["triggered"]:
            attack_category = "Anomalous"
        else:
            attack_category = "Benign"

        if hybrid_score >= 0.85:
            severity = "critical"
        elif hybrid_score >= 0.7:
            severity = "high"
        elif hybrid_score >= 0.45:
            severity = "medium"
        else:
            severity = "low"

        reasons: List[str] = []
        reasons.extend(sig["matched_rules"])
        reasons.extend(stat["reasons"])
        if anom["is_anomaly"]:
            reasons.append(
                f"Isolation Forest anomaly signal (score={anom['anomaly_score']:.2f})"
            )
        if clf["predicted_category"] != "Benign" and clf["attack_probability"] >= 0.5:
            reasons.append(
                f"Classifier ({clf['classifier_type']}): {clf['predicted_category']} "
                f"(p={clf['attack_probability']:.2f})"
            )
        if rep["matched"] and rep["details"]:
            reasons.append(
                f"Threat intel match: {rep['details']['indicator']} "
                f"({rep['details']['category']})"
            )
        reasons.extend(beh["reasons"])

        layers = {
            "signature": sig,
            "statistical": stat,
            "anomaly": anom,
            "classification": clf,
            "reputation": rep,
            "behavioural": beh,
        }

        return {
            "hybrid_score": hybrid_score,
            "attack_category": attack_category,
            "severity": severity,
            "confidence": hybrid_score,
            "should_alert": bool(should_alert),
            "should_block": bool(should_block),
            "reasons": reasons,
            "layers": layers,
            "feature_vector": features,
        }
