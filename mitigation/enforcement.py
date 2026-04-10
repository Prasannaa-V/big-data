"""
Enforcement Engine
==================
Executes mitigation actions defined by the playbooks.

In this educational/simulation environment the engine:
  - Maintains an in-memory IP blocklist (persisted to JSON)
  - Maintains an in-memory rate-limit table
  - Writes every action to an audit log (JSON lines file + Kafka audit_log topic)

In production these would call firewall APIs, WAF configs, etc.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import threading
import urllib.request
import urllib.error
from typing import Any

from kafka import KafkaProducer


# =====================================================================
#  Configuration
# =====================================================================

from config.settings import (
    KAFKA_BOOTSTRAP_SERVERS,
    ENFORCEMENT_MODE,
    ENFORCEMENT_DRY_RUN,
    ENFORCEMENT_CHAIN,
    SOAR_WEBHOOK_ENABLED,
    SOAR_WEBHOOK_URL,
    SOAR_WEBHOOK_TOKEN,
    SOAR_WEBHOOK_TIMEOUT_SECONDS,
)

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
BLOCKLIST_FILE = os.path.join(DATA_DIR, "blocklist.json")
RATE_LIMITS_FILE = os.path.join(DATA_DIR, "rate_limits.json")
AUDIT_LOG_FILE = os.path.join(DATA_DIR, "audit_log.jsonl")

KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", KAFKA_BOOTSTRAP_SERVERS)
AUDIT_TOPIC = "audit_log"


class EnforcementAdapter:
    """Base adapter for optional real-world enforcement hooks."""

    mode = "file"

    def block_ip(self, src_ip: str, duration_minutes: int) -> dict[str, Any]:
        return {"mode": self.mode, "status": "noop", "ip": src_ip, "duration_minutes": duration_minutes}

    def rate_limit(self, src_ip: str, requests_per_minute: int) -> dict[str, Any]:
        return {"mode": self.mode, "status": "noop", "ip": src_ip, "rpm": requests_per_minute}


class FileEnforcementAdapter(EnforcementAdapter):
    """Simulation adapter: no host-level side effects."""

    mode = "file"


class IptablesEnforcementAdapter(EnforcementAdapter):
    """Linux iptables adapter (optional), dry-run by default."""

    mode = "iptables"

    def __init__(self, chain: str = ENFORCEMENT_CHAIN, dry_run: bool = ENFORCEMENT_DRY_RUN):
        self.chain = chain
        self.dry_run = dry_run

    def _run(self, cmd: list[str]) -> dict[str, Any]:
        if self.dry_run:
            return {"mode": self.mode, "status": "dry_run", "command": " ".join(cmd)}

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return {
                "mode": self.mode,
                "status": "error",
                "command": " ".join(cmd),
                "stderr": (proc.stderr or "").strip(),
            }
        return {"mode": self.mode, "status": "success", "command": " ".join(cmd)}

    def block_ip(self, src_ip: str, duration_minutes: int) -> dict[str, Any]:
        cmd = ["iptables", "-I", self.chain, "-s", src_ip, "-j", "DROP"]
        return self._run(cmd)

    def rate_limit(self, src_ip: str, requests_per_minute: int) -> dict[str, Any]:
        per_second = max(1, requests_per_minute // 60)
        cmd = [
            "iptables", "-I", self.chain,
            "-s", src_ip,
            "-m", "limit",
            "--limit", f"{per_second}/second",
            "--limit-burst", "5",
            "-j", "ACCEPT",
        ]
        return self._run(cmd)


def build_enforcement_adapter(mode: str) -> EnforcementAdapter:
    selected = (mode or "file").lower()
    if selected == "iptables":
        return IptablesEnforcementAdapter()
    return FileEnforcementAdapter()


# =====================================================================
#  Enforcement Engine class
# =====================================================================

class EnforcementEngine:
    """Simulated enforcement engine for cyber-defense mitigations."""

    def __init__(self, kafka_servers: str = KAFKA_SERVERS):
        os.makedirs(DATA_DIR, exist_ok=True)

        self._lock = threading.Lock()
        self._blocklist: dict[str, dict] = self._load_json(BLOCKLIST_FILE)
        self._rate_limits: dict[str, dict] = self._load_json(RATE_LIMITS_FILE)
        self.enforcement_mode = os.environ.get("ENFORCEMENT_MODE", ENFORCEMENT_MODE)
        self._adapter = build_enforcement_adapter(self.enforcement_mode)
        self.soar_webhook_enabled = os.environ.get("SOAR_WEBHOOK_ENABLED", str(SOAR_WEBHOOK_ENABLED)).lower() == "true"
        self.soar_webhook_url = os.environ.get("SOAR_WEBHOOK_URL", SOAR_WEBHOOK_URL)
        self.soar_webhook_token = os.environ.get("SOAR_WEBHOOK_TOKEN", SOAR_WEBHOOK_TOKEN)
        self.soar_webhook_timeout_seconds = float(
            os.environ.get("SOAR_WEBHOOK_TIMEOUT_SECONDS", str(SOAR_WEBHOOK_TIMEOUT_SECONDS))
        )

        # Counters
        self.stats = {
            "total_actions": 0,
            "ips_blocked": 0,
            "rate_limits_applied": 0,
            "logs_written": 0,
            "soar_notifications": 0,
            "soar_notification_errors": 0,
        }

        # Kafka producer for audit log
        try:
            self._producer = KafkaProducer(
                bootstrap_servers=kafka_servers,
                value_serializer=lambda v: json.dumps(v).encode(),
                key_serializer=lambda k: k.encode() if k else None,
            )
        except Exception as exc:
            print(f"[ENFORCE] WARNING: Kafka producer init failed: {exc}")
            self._producer = None

    # -----------------------------------------------------------------
    #  Public API
    # -----------------------------------------------------------------

    def execute(self, response: dict[str, Any]) -> dict[str, Any]:
        """
        Execute all actions in a response plan.

        Returns the response with updated status and execution log.
        """
        src_ip = response.get("src_ip", "unknown")
        actions = response.get("actions", [])
        results = []

        for action in actions:
            result = self._execute_single(action, src_ip, response)
            results.append(result)
            self.stats["total_actions"] += 1

        response["status"] = "executed"
        response["execution_log"] = results
        response["executed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()

        # Write to audit log
        audit_entry = self._write_audit(response)
        self._notify_soar(response, audit_entry)

        return response

    # -----------------------------------------------------------------
    #  Action handlers
    # -----------------------------------------------------------------

    def _execute_single(
        self, action: dict, src_ip: str, response: dict
    ) -> dict[str, Any]:
        """Dispatch a single action to the appropriate handler."""
        action_type = action.get("type", "unknown")

        if action_type == "block_ip":
            return self._block_ip(src_ip, action)
        elif action_type == "rate_limit":
            return self._rate_limit(src_ip, action)
        elif action_type == "log":
            return self._log_action(src_ip, action, response)
        else:
            return {"action": action_type, "status": "skipped", "reason": "unknown action type"}

    def _block_ip(self, src_ip: str, action: dict) -> dict:
        """Add IP to blocklist."""
        now = dt.datetime.now(dt.timezone.utc)
        duration = action.get("duration_minutes", 30)
        expires = now + dt.timedelta(minutes=duration)

        with self._lock:
            self._blocklist[src_ip] = {
                "blocked_at": now.isoformat(),
                "expires_at": expires.isoformat(),
                "duration_minutes": duration,
            }
            self._save_json(BLOCKLIST_FILE, self._blocklist)
            self.stats["ips_blocked"] += 1

        print(f"  [BLOCK] {src_ip} blocked for {duration}min (expires {expires.strftime('%H:%M:%S')})")
        adapter_result = self._adapter.block_ip(src_ip, duration)
        return {
            "action": "block_ip",
            "status": "success",
            "ip": src_ip,
            "expires": expires.isoformat(),
            "enforcement": adapter_result,
        }

    def _rate_limit(self, src_ip: str, action: dict) -> dict:
        """Apply rate limit to IP."""
        rpm = action.get("requests_per_minute", 10)

        with self._lock:
            self._rate_limits[src_ip] = {
                "requests_per_minute": rpm,
                "applied_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            }
            self._save_json(RATE_LIMITS_FILE, self._rate_limits)
            self.stats["rate_limits_applied"] += 1

        print(f"  [RATE]  {src_ip} limited to {rpm} req/min")
        adapter_result = self._adapter.rate_limit(src_ip, rpm)
        return {
            "action": "rate_limit",
            "status": "success",
            "ip": src_ip,
            "rpm": rpm,
            "enforcement": adapter_result,
        }

    def _log_action(self, src_ip: str, action: dict, response: dict) -> dict:
        """Log the mitigation event."""
        msg = action.get("message", "action logged")
        print(f"  [LOG]   {src_ip}: {msg}")
        self.stats["logs_written"] += 1
        return {"action": "log", "status": "success", "message": msg}

    # -----------------------------------------------------------------
    #  Audit logging
    # -----------------------------------------------------------------

    def _write_audit(self, response: dict):
        """Write audit entry to JSONL file and Kafka audit_log topic."""
        audit_entry = {
            "audit_time": dt.datetime.now(dt.timezone.utc).isoformat(),
            "response_id": response.get("response_id"),
            "src_ip": response.get("src_ip"),
            "attack_type": response.get("attack_type"),
            "severity": response.get("severity"),
            "status": response.get("status"),
            "actions_count": len(response.get("actions", [])),
            "playbook_name": response.get("playbook_name"),
            "enforcement_mode": self.enforcement_mode,
        }

        # Append to local JSONL file
        try:
            with open(AUDIT_LOG_FILE, "a") as f:
                f.write(json.dumps(audit_entry) + "\n")
        except OSError as exc:
            print(f"[ENFORCE] WARNING: Could not write audit file: {exc}")

        # Publish to Kafka audit_log topic
        if self._producer:
            try:
                self._producer.send(
                    AUDIT_TOPIC,
                    key=response.get("src_ip"),
                    value=audit_entry,
                )
            except Exception as exc:
                print(f"[ENFORCE] WARNING: Could not publish audit: {exc}")

        return audit_entry

    def _notify_soar(self, response: dict, audit_entry: dict) -> None:
        """Send mitigation outcome to an external SOAR/SIEM webhook when enabled."""
        if not self.soar_webhook_enabled or not self.soar_webhook_url:
            return

        payload = {
            "event_type": "mitigation_execution",
            "response": response,
            "audit": audit_entry,
        }

        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.soar_webhook_token:
            headers["Authorization"] = f"Bearer {self.soar_webhook_token}"

        request = urllib.request.Request(
            self.soar_webhook_url,
            data=data,
            method="POST",
            headers=headers,
        )

        try:
            with urllib.request.urlopen(request, timeout=self.soar_webhook_timeout_seconds) as resp:
                if 200 <= resp.status < 300:
                    self.stats["soar_notifications"] += 1
                else:
                    self.stats["soar_notification_errors"] += 1
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            self.stats["soar_notification_errors"] += 1
            print(f"[ENFORCE] WARNING: SOAR webhook notification failed: {exc}")

    # -----------------------------------------------------------------
    #  State helpers
    # -----------------------------------------------------------------

    @property
    def blocklist(self) -> dict:
        """Return a copy of the current blocklist."""
        with self._lock:
            return dict(self._blocklist)

    @property
    def rate_limits(self) -> dict:
        """Return a copy of the current rate-limit table."""
        with self._lock:
            return dict(self._rate_limits)

    def cleanup_expired(self) -> int:
        """Remove expired entries from the blocklist. Returns count removed."""
        now = dt.datetime.now(dt.timezone.utc)
        removed = 0
        with self._lock:
            expired = [
                ip for ip, info in self._blocklist.items()
                if dt.datetime.fromisoformat(info["expires_at"]) <= now
            ]
            for ip in expired:
                del self._blocklist[ip]
                removed += 1
            if removed:
                self._save_json(BLOCKLIST_FILE, self._blocklist)
        return removed

    def flush(self):
        """Flush Kafka producer."""
        if self._producer:
            self._producer.flush()

    # -----------------------------------------------------------------
    #  Persistence helpers
    # -----------------------------------------------------------------

    @staticmethod
    def _load_json(path: str) -> dict:
        """Load a JSON file or return empty dict."""
        try:
            with open(path) as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    @staticmethod
    def _save_json(path: str, data: dict):
        """Atomically write JSON file."""
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
