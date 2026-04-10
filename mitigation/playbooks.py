"""
Mitigation Playbooks
====================
Define response actions for each attack type and severity level.

Each playbook returns a structured action dict that the enforcement
engine can execute.  Playbooks are pure-logic — no I/O side effects.
"""

from __future__ import annotations
import datetime as dt
from typing import Any


# =====================================================================
#  Playbook definitions
# =====================================================================

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "brute_force": {
        "description": "Block source IP and enforce temporary lockout",
        "actions": [
            {"type": "block_ip", "duration_minutes": 30},
            {"type": "rate_limit", "requests_per_minute": 5},
            {"type": "log", "message": "Brute-force mitigation applied"},
        ],
    },
    "dos": {
        "description": "Rate-limit aggressively and add to watchlist",
        "actions": [
            {"type": "block_ip", "duration_minutes": 60},
            {"type": "rate_limit", "requests_per_minute": 1},
            {"type": "log", "message": "DoS mitigation applied"},
        ],
    },
    "port_scan": {
        "description": "Rate-limit and alert SOC team",
        "actions": [
            {"type": "rate_limit", "requests_per_minute": 10},
            {"type": "log", "message": "Port-scan mitigation applied"},
        ],
    },
    "web_scan": {
        "description": "Block suspicious paths and rate-limit",
        "actions": [
            {"type": "rate_limit", "requests_per_minute": 10},
            {"type": "log", "message": "Web-scan mitigation applied"},
        ],
    },
    "privilege_escalation": {
        "description": "Block IP immediately, notify admin",
        "actions": [
            {"type": "block_ip", "duration_minutes": 120},
            {"type": "rate_limit", "requests_per_minute": 0},
            {"type": "log", "message": "Privilege-escalation mitigation applied"},
        ],
    },
}


def get_playbook(attack_type: str) -> dict[str, Any]:
    """
    Return the playbook for *attack_type*.
    Falls back to a generic logging-only playbook.
    """
    return PLAYBOOKS.get(attack_type, {
        "description": f"Unknown attack type: {attack_type}",
        "actions": [
            {"type": "log", "message": f"No playbook for {attack_type}"},
        ],
    })


def build_response(
    *,
    src_ip: str,
    attack_type: str,
    severity: str,
    description: str = "",
    alert_time: str | None = None,
) -> dict[str, Any]:
    """
    Build a complete response plan by merging alert detail with the playbook.

    Returns a dict that the enforcement engine will execute.
    """
    playbook = get_playbook(attack_type)
    now = dt.datetime.now(dt.timezone.utc).isoformat()

    return {
        "response_id": f"resp-{now}",
        "issued_at": now,
        "alert_time": alert_time or now,
        "src_ip": src_ip,
        "attack_type": attack_type,
        "severity": severity,
        "description": description,
        "playbook_name": attack_type,
        "playbook_description": playbook["description"],
        "actions": playbook["actions"],
        "status": "pending",
    }
