"""Tests for nftables firewall safety guards, allowlist, alert-only mode, and block expiry."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "src" / "python"))

from database import FirewallDatabase
from firewall import NftablesFirewall


def make_fw_config(tmp_path: Path, alert_only: bool = True) -> dict:
    cfg = json.loads((ROOT_DIR / "config" / "config.json").read_text(encoding="utf-8"))
    cfg["database"]["path"] = str(tmp_path / "fw_test.db")
    cfg["firewall"]["alert_only"] = alert_only
    cfg["firewall"]["dry_run"] = True
    cfg["firewall"]["block_duration_seconds"] = 60
    cfg["firewall"]["management_ips"] = ["10.99.99.10"]
    return cfg


def test_allowlist_and_protected_ips_never_blocked(tmp_path: Path) -> None:
    cfg = make_fw_config(tmp_path, alert_only=False)
    db = FirewallDatabase(cfg["database"]["path"])
    fw = NftablesFirewall(cfg, db=db)

    for protected_ip in ["127.0.0.1", "127.0.1.1", "169.254.1.5", "10.99.99.10", "invalid-ip"]:
        res = fw.block_ip(protected_ip, reason="test_attack")
        assert res["blocked"] is False
        assert res["action"] == "skip_allowlist"

    events = db.get_firewall_events()
    assert len(events) == 5
    assert all(ev["action"] == "skip_allowlist" for ev in events)
    db.close()


def test_alert_only_mode_prevents_blocking(tmp_path: Path) -> None:
    cfg = make_fw_config(tmp_path, alert_only=True)
    db = FirewallDatabase(cfg["database"]["path"])
    fw = NftablesFirewall(cfg, db=db)

    res = fw.block_ip("198.51.100.42", reason="port_scan")
    assert res["blocked"] is False
    assert res["action"] == "skip_alert_only"
    assert fw.get_active_blocks() == []
    db.close()


def test_temporary_block_expiry_and_manual_unblock(tmp_path: Path) -> None:
    cfg = make_fw_config(tmp_path, alert_only=False)
    db = FirewallDatabase(cfg["database"]["path"])
    fw = NftablesFirewall(cfg, db=db)

    blk = fw.block_ip("198.51.100.77", reason="syn_flood", duration_seconds=30)
    assert blk["blocked"] is True
    assert blk["action"] == "block"
    assert len(fw.get_active_blocks()) == 1

    # Simulate TTL expiration
    expired = fw.expire_blocks(now=time.time() + 45)
    assert expired == ["198.51.100.77"]
    assert fw.get_active_blocks() == []

    # Re-block and manually unblock
    blk2 = fw.block_ip("203.0.113.88", reason="port_scan", duration_seconds=120)
    assert blk2["blocked"] is True
    unblk = fw.unblock_ip("203.0.113.88", reason="manual_unblock")
    assert unblk["unblocked"] is True
    assert fw.get_active_blocks() == []

    actions = [ev["action"] for ev in db.get_firewall_events()]
    assert "block" in actions
    assert "expire_unblock" in actions
    assert "unblock" in actions
    db.close()


def test_permanent_block_never_expires_until_unblocked(tmp_path: Path) -> None:
    cfg = make_fw_config(tmp_path, alert_only=False)
    db = FirewallDatabase(cfg["database"]["path"])
    fw = NftablesFirewall(cfg, db=db)

    blk = fw.block_ip("198.51.100.99", reason="repeat_offender", permanent=True)
    assert blk["blocked"] is True
    assert blk["permanent"] is True
    assert blk["expires_at"] is None

    # Far future expiry sweep must NOT remove a permanent block
    expired = fw.expire_blocks(now=time.time() + 10_000_000)
    assert expired == []

    # Reconstruct from a fresh instance (simulating Streamlit rerun / restart)
    fw2 = NftablesFirewall(cfg, db=db)
    active = fw2.get_active_blocks()
    assert len(active) == 1
    assert active[0]["ip"] == "198.51.100.99"
    assert active[0]["permanent"] is True
    assert active[0]["expires_at"] is None
    assert active[0]["remaining_seconds"] is None

    # Only manual unblock removes it
    unblk = fw2.unblock_ip("198.51.100.99", reason="manual_unblock")
    assert unblk["unblocked"] is True
    assert fw2.get_active_blocks() == []
    db.close()
