"""nftables firewall enforcement with allowlist safety, temporary expiry, and audit logging."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional

from database import FirewallDatabase

PROTECTED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
]


class NftablesFirewall:
    """Manages temporary IP blocks using Linux nftables with safety guards."""

    def __init__(
        self,
        config: Dict[str, Any],
        db: Optional[FirewallDatabase] = None,
    ) -> None:
        fw_cfg = config.get("firewall", {})
        self.db = db
        self.alert_only: bool = bool(fw_cfg.get("alert_only", True))
        self.dry_run: bool = bool(fw_cfg.get("dry_run", False))
        self.table_name: str = fw_cfg.get("table_name", "ai_firewall")
        self.chain_name: str = fw_cfg.get("chain_name", "input")
        self.set_name: str = fw_cfg.get("set_name", "blocked_ips")
        self.block_duration_seconds: int = int(fw_cfg.get("block_duration_seconds", 300))

        self._allowlist_nets: List[ipaddress.IPv4Network] = list(PROTECTED_NETWORKS)
        for entry in fw_cfg.get("allowlist", []) + fw_cfg.get("management_ips", []):
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    self._allowlist_nets.append(net)
            except ValueError:
                continue

        self._lock = threading.RLock()
        self._active_blocks: Dict[str, Dict[str, Any]] = {}
        self._nft_available = shutil.which("nft") is not None
        self._initialized_nft = False

    def is_allowlisted(self, ip_str: str) -> bool:
        """Return True if IP is invalid, loopback, link-local, or explicitly allowlisted."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        if not isinstance(addr, ipaddress.IPv4Address):
            return True
        if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        return any(addr in net for net in self._allowlist_nets)

    def _run_nft(self, args: List[str]) -> Dict[str, Any]:
        if self.dry_run or not self._nft_available:
            return {
                "ok": True,
                "simulated": True,
                "cmd": " ".join(["nft", *args]),
                "detail": "dry_run" if self.dry_run else "nft binary unavailable",
            }
        try:
            proc = subprocess.run(
                ["nft", *args],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return {"ok": True, "simulated": False, "detail": proc.stdout.strip()}
            return {
                "ok": False,
                "simulated": False,
                "detail": proc.stderr.strip() or f"exit {proc.returncode}",
            }
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "simulated": False, "detail": str(exc)}

    def ensure_table_and_chain(self) -> Dict[str, Any]:
        """Idempotently create the dedicated nftables table, timeout set, and drop rule."""
        if self._initialized_nft:
            return {"ok": True, "detail": "already_initialized"}

        cmds = [
            ["add", "table", "inet", self.table_name],
            [
                "add",
                "set",
                "inet",
                self.table_name,
                self.set_name,
                "{",
                "type",
                "ipv4_addr;",
                "flags",
                "timeout;",
                "}",
            ],
            [
                "add",
                "chain",
                "inet",
                self.table_name,
                self.chain_name,
                "{",
                "type",
                "filter",
                "hook",
                "input",
                "priority",
                "0;",
                "policy",
                "accept;",
                "}",
            ],
        ]
        for args in cmds:
            res = self._run_nft(args)
            if not res["ok"]:
                return res

        # Check whether drop rule already exists before adding
        list_res = self._run_nft(["list", "chain", "inet", self.table_name, self.chain_name])
        if list_res["ok"] and f"@{self.set_name}" not in list_res.get("detail", ""):
            rule_res = self._run_nft(
                [
                    "add",
                    "rule",
                    "inet",
                    self.table_name,
                    self.chain_name,
                    "ip",
                    "saddr",
                    f"@{self.set_name}",
                    "drop",
                ]
            )
            if not rule_res["ok"]:
                return rule_res

        self._initialized_nft = True
        return {"ok": True, "detail": "initialized"}

    def _log_event(
        self,
        src_ip: str,
        action: str,
        reason: str,
        expires_at: Optional[float],
        success: bool,
        details: str,
    ) -> None:
        if self.db is not None:
            self.db.record_firewall_event(
                src_ip=src_ip,
                action=action,
                reason=reason,
                expires_at=expires_at,
                success=success,
                details=details,
            )

    def block_ip(
        self,
        ip_str: str,
        reason: str,
        duration_seconds: Optional[int] = None,
        force_enforce: bool = False,
        permanent: bool = False,
    ) -> Dict[str, Any]:
        """Block an IP address temporarily (with TTL) or permanently until unblocked."""
        with self._lock:
            if self.is_allowlisted(ip_str):
                self._log_event(
                    ip_str, "skip_allowlist", reason, None, True, "Protected/allowlisted IP"
                )
                return {"action": "skip_allowlist", "blocked": False, "ip": ip_str}

            if self.alert_only and not force_enforce:
                self._log_event(
                    ip_str, "skip_alert_only", reason, None, True, "alert_only=true"
                )
                return {"action": "skip_alert_only", "blocked": False, "ip": ip_str}

            if permanent:
                expires_at: Optional[float] = None
                element_args = [
                    "add",
                    "element",
                    "inet",
                    self.table_name,
                    self.set_name,
                    "{",
                    ip_str,
                    "}",
                ]
            else:
                ttl = int(duration_seconds or self.block_duration_seconds)
                expires_at = time.time() + ttl
                element_args = [
                    "add",
                    "element",
                    "inet",
                    self.table_name,
                    self.set_name,
                    "{",
                    ip_str,
                    "timeout",
                    f"{ttl}s",
                    "}",
                ]

            init_res = self.ensure_table_and_chain()
            if not init_res["ok"]:
                self._log_event(
                    ip_str,
                    "block_failed",
                    reason,
                    expires_at,
                    False,
                    init_res.get("detail", "nft init failed"),
                )
                return {
                    "action": "block_failed",
                    "blocked": False,
                    "ip": ip_str,
                    "detail": init_res.get("detail", ""),
                }

            res = self._run_nft(element_args)
            if res["ok"]:
                self._active_blocks[ip_str] = {
                    "ip": ip_str,
                    "reason": reason,
                    "blocked_at": time.time(),
                    "expires_at": expires_at,
                    "permanent": permanent,
                    "simulated": res.get("simulated", False),
                }
                self._log_event(
                    ip_str,
                    "block",
                    reason,
                    expires_at,
                    True,
                    res.get("cmd", res.get("detail", "")),
                )
                return {
                    "action": "block",
                    "blocked": True,
                    "ip": ip_str,
                    "expires_at": expires_at,
                    "permanent": permanent,
                    "simulated": res.get("simulated", False),
                }

            self._log_event(
                ip_str, "block_failed", reason, expires_at, False, res.get("detail", "")
            )
            return {
                "action": "block_failed",
                "blocked": False,
                "ip": ip_str,
                "detail": res.get("detail", ""),
            }

    def unblock_ip(self, ip_str: str, reason: str = "manual_unblock") -> Dict[str, Any]:
        """Remove an IP address from the nftables block set."""
        with self._lock:
            res = self._run_nft(
                ["delete", "element", "inet", self.table_name, self.set_name, "{", ip_str, "}"]
            )
            removed = self._active_blocks.pop(ip_str, None) is not None
            action = "expire_unblock" if reason == "expired" else "unblock"
            # If dry_run or removed from tracking, treat missing element in nft gracefully
            ok = res["ok"] or removed
            self._log_event(ip_str, action, reason, None, ok, res.get("detail", ""))
            return {"action": action, "unblocked": ok, "ip": ip_str}

    def expire_blocks(self, now: Optional[float] = None) -> List[str]:
        """Expire any temporary blocks whose TTL has elapsed."""
        current = now if now is not None else time.time()
        expired_ips: List[str] = []
        with self._lock:
            for ip_str, info in list(self._active_blocks.items()):
                exp = info.get("expires_at")
                if exp is not None and exp <= current:
                    self.unblock_ip(ip_str, reason="expired")
                    expired_ips.append(ip_str)
        return expired_ips

    def get_active_blocks(self) -> List[Dict[str, Any]]:
        """Return currently active temporary blocks with remaining TTL."""
        now = time.time()
        with self._lock:
            self.expire_blocks(now)
            merged: Dict[str, Dict[str, Any]] = {}

            if self.db is not None:
                # Reconstruct active blocks across processes/reruns from SQLite audit log
                latest_by_ip: Dict[str, Dict[str, Any]] = {}
                for ev in self.db.get_firewall_events(limit=500):
                    if ev["action"] in ("block", "unblock", "expire_unblock") and ev["success"]:
                        ip = ev["src_ip"]
                        if ip not in latest_by_ip:
                            latest_by_ip[ip] = ev
                for ip, ev in latest_by_ip.items():
                    exp = ev.get("expires_at")
                    if ev["action"] == "block" and (exp is None or float(exp) > now):
                        merged[ip] = {
                            "ip": ip,
                            "reason": ev["reason"],
                            "blocked_at": float(ev["created_at"]),
                            "expires_at": None if exp is None else float(exp),
                            "permanent": exp is None,
                            "simulated": "dry_run" in str(ev.get("details", "")),
                        }

            for ip, info in self._active_blocks.items():
                exp = info.get("expires_at")
                if exp is None or exp > now:
                    merged[ip] = dict(info)

            result: List[Dict[str, Any]] = []
            for info in merged.values():
                item = dict(info)
                exp = item.get("expires_at")
                item["permanent"] = exp is None
                item["remaining_seconds"] = (
                    None if exp is None else max(0, int(exp - now))
                )
                result.append(item)
            return sorted(
                result,
                key=lambda x: (x["expires_at"] is not None, -(x["expires_at"] or 0.0), -x["blocked_at"]),
            )
