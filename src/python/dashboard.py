"""Streamlit monitoring, hybrid detection inspection, adaptive feedback, and firewall control dashboard."""

from __future__ import annotations

from datetime import datetime
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict

import pandas as pd
import streamlit as st

PYTHON_DIR = Path(__file__).resolve().parent
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from anomaly_detector import ATTACK_CATEGORIES, HybridMLModels
from database import FirewallDatabase
from firewall import NftablesFirewall

CONFIG_PATH = Path("config/config.json")


def load_config() -> Dict[str, Any]:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


@st.cache_resource(scope="session")
def get_resources() -> tuple[Dict[str, Any], FirewallDatabase, HybridMLModels, NftablesFirewall]:
    config = load_config()
    db = FirewallDatabase(config.get("database", {}).get("path", "data/firewall.db"))
    model_cfg = config.get("models", {})
    ml_models = HybridMLModels(
        isolation_forest_path=model_cfg.get("isolation_forest_path", "models/isolation_forest.pkl"),
        classifier_path=model_cfg.get("classifier_path", "models/classifier.pkl"),
        classifier_type=model_cfg.get("classifier_type", "random_forest"),
        contamination=model_cfg.get("contamination", 0.05),
        anomaly_threshold=model_cfg.get("anomaly_threshold", 0.6),
    )
    firewall = NftablesFirewall(config, db=db)
    return config, db, ml_models, firewall


@st.fragment(run_every=5)
def main() -> None:
    st.title("AI-Based Network Firewall")
    st.caption("Dashboard data refreshes automatically every 5 seconds.")

    config, db, ml_models, firewall = get_resources()
    alert_only = config.get("firewall", {}).get("alert_only", True)
    mode_label = "Alert-Only (Safe Mode)" if alert_only else "Active Enforcement (nftables)"
    st.caption(
        f"Mode: **{mode_label}** | Classifier: **{ml_models.classifier_type}** | "
        f"Anomaly Model: **Isolation Forest**"
    )

    if st.sidebar.button("Refresh Data"):
        st.rerun()

    metrics = db.get_summary_metrics()
    active_blocks = firewall.get_active_blocks()

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Flow Summaries", metrics["total_flows"])
    c2.metric("Total Packets", metrics["total_packets"])
    c3.metric("Open Alerts", metrics["open_alerts"])
    c4.metric("Confirmed Malicious", metrics["confirmed_malicious"])
    c5.metric("False Positives", metrics["false_positives"])
    c6.metric("Active Blocks", len(active_blocks))

    tab_traffic, tab_alerts, tab_feedback, tab_firewall = st.tabs(
        [
            "Traffic Summaries",
            "Alerts & Hybrid Layers",
            "Adaptive Learning Feedback",
            "Firewall & Blocklist",
        ]
    )

    with tab_traffic:
        st.subheader("Recent Traffic Flows")
        traffic = db.get_recent_traffic(limit=250)
        if not traffic:
            st.info("No traffic flows recorded yet. Start the C engine or run `python src/python/main.py --demo`.")
        else:
            df = pd.DataFrame(traffic)
            df["time"] = pd.to_datetime(df["created_at"], unit="s")
            col_left, col_right = st.columns(2)
            with col_left:
                st.markdown("**Traffic Volume Over Time (Bytes)**")
                chart_df = df.sort_values("time").set_index("time")[["bytes", "packet_count"]]
                st.line_chart(chart_df)
            with col_right:
                st.markdown("**Flows by Protocol**")
                proto_counts = df["protocol"].value_counts()
                st.bar_chart(proto_counts)

            df["hybrid_score"] = df["hybrid_score"].map(lambda x: f"{float(x) * 100:.1f}%")
            st.dataframe(
                df[
                    [
                        "time",
                        "src_ip",
                        "dst_ip",
                        "protocol",
                        "dst_port",
                        "packet_count",
                        "syn_count",
                        "bytes",
                        "unique_dst_ports",
                        "hybrid_score",
                        "predicted_category",
                    ]
                ],
                use_container_width=True,
                hide_index=True,
            )

    with tab_alerts:
        st.subheader("Security Alerts & 6-Layer Hybrid Detection Breakdown")
        status_filter = st.selectbox(
            "Filter by status", ["all", "open", "confirmed_malicious", "false_positive"]
        )
        alerts = db.get_alerts(
            status=None if status_filter == "all" else status_filter, limit=100
        )
        if not alerts:
            st.info("No alerts matching the selected filter.")
        else:
            alert_df = pd.DataFrame(
                [
                    {
                        "id": a["id"],
                        "time": pd.to_datetime(a["created_at"], unit="s"),
                        "src_ip": a["src_ip"],
                        "dst_ip": a["dst_ip"],
                        "protocol": a["protocol"],
                        "dst_port": a["dst_port"],
                        "category": a["attack_category"],
                        "severity": a["severity"],
                        "score": f"{float(a['hybrid_score']) * 100:.1f}%",
                        "status": a["status"],
                        "action": a["action_taken"],
                    }
                    for a in alerts
                ]
            )
            st.dataframe(alert_df, use_container_width=True, hide_index=True)

            selected_id = st.selectbox(
                "Inspect Alert ID", [a["id"] for a in alerts], key="inspect_alert_id"
            )
            selected = next(a for a in alerts if a["id"] == selected_id)
            st.markdown(f"**Reasons:** {', '.join(selected['reasons']) or 'N/A'}")
            layers = selected["detection_layers"]
            lcols = st.columns(3)
            layer_items = [
                ("1. Signature Rules", layers.get("signature", {})),
                ("2. Statistical Thresholds", layers.get("statistical", {})),
                ("3. Isolation Forest Anomaly", layers.get("anomaly", {})),
                ("4. Classification (RF/XGB)", layers.get("classification", {})),
                ("5. Threat Intel Reputation", layers.get("reputation", {})),
                ("6. Behavioural Time-Series", layers.get("behavioural", {})),
            ]
            for idx, (title, payload) in enumerate(layer_items):
                with lcols[idx % 3]:
                    st.markdown(f"**{title}**")
                    st.json(payload)

    with tab_feedback:
        st.subheader("Administrator Alert Review & Adaptive Retraining")
        st.write(
            "Mark alerts as **malicious** or **legitimate** (false positive), store feedback, "
            "and retrain the Isolation Forest and Classification models to reduce false positives over time."
        )

        open_alerts = db.get_alerts(status="open", limit=100)
        if not open_alerts:
            st.success("All alerts have been reviewed.")
        else:
            options = {
                a["id"]: (
                    f"#{a['id']} | {a['src_ip']} -> {a['dst_ip']}:{a['dst_port']} "
                    f"({a['attack_category']}, score={float(a['hybrid_score']) * 100:.1f}%)"
                )
                for a in open_alerts
            }
            target_id = st.selectbox(
                "Select Open Alert to Review",
                list(options.keys()),
                format_func=lambda k: options[k],
            )
            target_alert = next(a for a in open_alerts if a["id"] == target_id)

            with st.form("feedback_form"):
                verdict_label = st.radio(
                    "Administrator Assessment",
                    ["malicious", "legitimate"],
                    horizontal=True,
                )
                cat_choices = [c for c in ATTACK_CATEGORIES if c != "Benign"]
                default_cat = (
                    target_alert["attack_category"]
                    if target_alert["attack_category"] in cat_choices
                    else "Anomalous"
                )
                attack_cat = st.selectbox(
                    "Attack Category (if malicious)",
                    cat_choices,
                    index=cat_choices.index(default_cat),
                )
                notes = st.text_input("Review Notes (optional)")
                submitted = st.form_submit_button("Submit Feedback")
                if submitted:
                    db.submit_feedback(
                        alert_id=target_id,
                        label=verdict_label,
                        attack_category=attack_cat,
                        notes=notes,
                    )
                    st.success(f"Feedback recorded for Alert #{target_id} ({verdict_label}).")
                    st.rerun()

        st.divider()
        col_fb, col_retrain = st.columns([2, 1])
        with col_fb:
            st.markdown(f"**Pending Unincorporated Feedback:** {metrics['pending_feedback']}")
            fb_records = db.get_feedback_records(include_used=True)
            if fb_records:
                fb_df = pd.DataFrame(
                    [
                        {
                            "id": r["id"],
                            "alert_id": r["alert_id"],
                            "src_ip": r["src_ip"],
                            "label": r["label"],
                            "category": r["attack_category"],
                            "used": bool(r["used_for_training"]),
                            "notes": r["notes"],
                        }
                        for r in fb_records
                    ]
                )
                st.dataframe(fb_df, use_container_width=True, hide_index=True)

        with col_retrain:
            st.markdown("**Adaptive Model Update**")
            if st.button("Retrain Models from Feedback", type="primary"):
                if not fb_records:
                    st.warning("No stored feedback records yet.")
                else:
                    fp_weight = float(
                        config.get("adaptive_learning", {}).get("false_positive_weight", 2.0)
                    )
                    res = ml_models.retrain_from_feedback(
                        fb_records, false_positive_weight=fp_weight
                    )
                    if res.get("retrained"):
                        db.mark_feedback_used([r["id"] for r in fb_records])
                        db.record_retraining_run(
                            feedback_count=res["feedback_count"],
                            malicious_count=res["malicious_count"],
                            legitimate_count=res["legitimate_count"],
                            classifier_type=res["classifier_type"],
                            accuracy_score=res["accuracy"],
                            notes="Dashboard adaptive retrain",
                        )
                        st.success(
                            f"Retrained {res['classifier_type']} + Isolation Forest "
                            f"using {res['feedback_count']} feedback records "
                            f"(accuracy={res['accuracy']:.2%})."
                        )
                    else:
                        st.warning(res.get("reason", "Retraining skipped."))

            runs = db.get_retraining_runs(limit=5)
            if runs:
                st.markdown("**Recent Retraining Runs**")
                st.dataframe(
                    pd.DataFrame(runs)[
                        ["id", "feedback_count", "legitimate_count", "malicious_count", "accuracy_score"]
                    ],
                    use_container_width=True,
                    hide_index=True,
                )

    with tab_firewall:
        st.subheader("nftables Blocklist & Enforcement Audit Log")

        st.markdown("**Suggested IPs to Block (from Open Suspicious Alerts)**")
        active_ip_set = {b["ip"] for b in active_blocks}
        fw_events_all = db.get_firewall_events(limit=500)
        latest_block_time: Dict[str, float] = {}
        for ev in fw_events_all:
            if ev["action"] == "block" and ev["success"]:
                ip_ev = ev["src_ip"]
                ts_ev = float(ev["created_at"])
                if ts_ev > latest_block_time.get(ip_ev, 0.0):
                    latest_block_time[ip_ev] = ts_ev

        open_alerts_fw = db.get_alerts(status="open", limit=200)
        suggestions_map: Dict[str, Dict[str, Any]] = {}
        for a in open_alerts_fw:
            ip = a["src_ip"]
            if ip in active_ip_set or firewall.is_allowlisted(ip):
                continue
            if float(a["created_at"]) <= latest_block_time.get(ip, 0.0):
                continue
            entry = suggestions_map.get(ip)
            score = float(a["hybrid_score"])
            reason_text = "; ".join(a.get("reasons", [])[:2]) or a["attack_category"]
            if entry is None:
                suggestions_map[ip] = {
                    "src_ip": ip,
                    "alert_count": 1,
                    "max_score": score,
                    "categories": {a["attack_category"]},
                    "reason": reason_text,
                }
            else:
                entry["alert_count"] += 1
                entry["categories"].add(a["attack_category"])
                if score > entry["max_score"]:
                    entry["max_score"] = score
                    entry["reason"] = reason_text

        suggestions = sorted(
            suggestions_map.values(),
            key=lambda x: (x["max_score"], x["alert_count"]),
            reverse=True,
        )[:10]

        if not suggestions:
            st.info("No suggested IPs to block right now.")
        else:
            sc_ttl, sc_perm = st.columns([2, 1])
            suggest_ttl = sc_ttl.number_input(
                "Suggested block TTL (seconds)",
                min_value=30,
                max_value=86400,
                value=int(config.get("firewall", {}).get("block_duration_seconds", 300)),
                key="suggest_ttl",
            )
            suggest_permanent = sc_perm.checkbox(
                "Permanent (until unblocked)", value=False, key="suggest_permanent"
            )
            for s in suggestions:
                sc1, sc2, sc3, sc4 = st.columns([2, 1, 3, 1])
                sc1.markdown(f"**`{s['src_ip']}`**")
                sc2.markdown(f"Score: `{s['max_score'] * 100:.1f}%` ({s['alert_count']} alerts)")
                sc3.caption(f"{', '.join(sorted(s['categories']))} — {s['reason']}")
                if sc4.button("Block", key=f"suggest_blk_{s['src_ip']}"):
                    res = firewall.block_ip(
                        s["src_ip"],
                        reason=f"suggested_block: {s['reason']}",
                        duration_seconds=None if suggest_permanent else int(suggest_ttl),
                        force_enforce=True,
                        permanent=suggest_permanent,
                    )
                    st.info(f"Result: {res}")
                    st.rerun()

        st.divider()
        col_blk, col_unblk = st.columns(2)
        with col_blk:
            with st.form("manual_block_form"):
                blk_ip = st.text_input("Block IP (IPv4)")
                blk_reason = st.text_input("Reason", value="manual_admin_block")
                blk_ttl = st.number_input("TTL (seconds)", min_value=30, max_value=86400, value=300)
                blk_permanent = st.checkbox("Permanent (until unblocked)", value=False)
                if st.form_submit_button("Block IP"):
                    if blk_ip.strip():
                        res = firewall.block_ip(
                            blk_ip.strip(),
                            reason=blk_reason,
                            duration_seconds=None if blk_permanent else int(blk_ttl),
                            force_enforce=True,
                            permanent=blk_permanent,
                        )
                        st.info(f"Result: {res}")
                        st.rerun()

        with col_unblk:
            with st.form("manual_unblock_form"):
                unblk_ip = st.text_input("Unblock IP (IPv4)")
                if st.form_submit_button("Unblock IP"):
                    if unblk_ip.strip():
                        res = firewall.unblock_ip(unblk_ip.strip(), reason="manual_unblock")
                        st.info(f"Result: {res}")
                        st.rerun()

        st.markdown("**Active Blocks (Temporary & Permanent)**")
        if active_blocks:
            h1, h2, h3, h4, h5, h6 = st.columns([2, 3, 2, 2, 1, 1])
            h1.caption("IP")
            h2.caption("Reason")
            h3.caption("Blocked At")
            h4.caption("Expires At")
            h5.caption("TTL Left")
            h6.caption("Action")
            for b in active_blocks:
                blocked_str = datetime.fromtimestamp(float(b["blocked_at"])).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                if b.get("permanent") or b.get("expires_at") is None:
                    expires_str = "Permanent"
                    ttl_str = "∞"
                else:
                    expires_str = datetime.fromtimestamp(float(b["expires_at"])).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    ttl_str = f"{b['remaining_seconds']}s"
                bc1, bc2, bc3, bc4, bc5, bc6 = st.columns([2, 3, 2, 2, 1, 1])
                bc1.markdown(f"**`{b['ip']}`**")
                bc2.caption(b["reason"])
                bc3.write(blocked_str)
                bc4.write(expires_str)
                bc5.write(ttl_str)
                if bc6.button("Unblock", key=f"active_unblk_{b['ip']}"):
                    res = firewall.unblock_ip(b["ip"], reason="manual_unblock")
                    st.info(f"Result: {res}")
                    st.rerun()
        else:
            st.info("No active blocks.")

        st.markdown("**Firewall Action History (SQLite)**")
        fw_events = db.get_firewall_events(limit=100)
        if fw_events:
            fw_df = pd.DataFrame(fw_events)
            fw_df["time"] = pd.to_datetime(fw_df["created_at"], unit="s")
            st.dataframe(
                fw_df[["time", "src_ip", "action", "reason", "success", "details"]],
                use_container_width=True,
                hide_index=True,
            )


if __name__ == "__main__":
    st.set_page_config(page_title="AI-Based Network Firewall", layout="wide")
    main()
