"""
JSON Formatter — normalizes raw parsed log entries into a consistent
JSON schema before publishing to Kafka.

Every event sent to the 'security_events' topic must conform to the
canonical schema defined here.
"""

import uuid
from datetime import datetime, timezone


# ---------- Canonical event schema (reference) ----------
# {
#   "event_id":    str  (UUID),
#   "timestamp":   str  (ISO-8601 UTC),
#   "event_type":  str  (login_success | login_failure | page_access |
#                         api_call | connection_attempt | firewall_alert |
#                         ids_alert),
#   "src_ip":      str,
#   "dst_port":    int,
#   "username":    str | None,
#   "http_method": str | None  (GET | POST | PUT | DELETE),
#   "endpoint":    str | None,
#   "status_code": int | None,
#   "user_agent":  str | None,
#   "bytes_sent":  int,
#   "protocol":    str | None  (TCP | UDP | ICMP | HTTP | HTTPS),
#   "label":       str  (normal | brute_force | port_scan | dos |
#                         web_scan | privilege_escalation | unknown),
# }


VALID_EVENT_TYPES = {
    "login_success", "login_failure", "page_access",
    "api_call", "connection_attempt", "firewall_alert", "ids_alert",
}

VALID_LABELS = {
    "normal", "brute_force", "port_scan", "dos",
    "web_scan", "privilege_escalation", "unknown",
    "slow_loris", "credential_stuffing", "sql_injection", "api_abuse",
}


def format_event(raw: dict) -> dict:
    """
    Accept a raw (possibly incomplete) event dict and return a fully
    normalised event that conforms to the canonical schema.

    Missing fields are filled with safe defaults.
    """
    return {
        "event_id":    raw.get("event_id") or str(uuid.uuid4()),
        "timestamp":   raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "event_type":  _normalise_event_type(raw.get("event_type")),
        "src_ip":      raw.get("src_ip") or "0.0.0.0",
        "dst_port":    _safe_int(raw.get("dst_port"), 0),
        "username":    raw.get("username"),
        "http_method": _normalise_method(raw.get("http_method")),
        "endpoint":    raw.get("endpoint"),
        "status_code": _safe_int(raw.get("status_code"), None),
        "user_agent":  raw.get("user_agent"),
        "bytes_sent":  _safe_int(raw.get("bytes_sent"), 0),
        "protocol":    raw.get("protocol"),
        "label":       raw.get("label", "unknown") if raw.get("label") in VALID_LABELS else "unknown",
    }


def format_batch(raw_events: list[dict]) -> list[dict]:
    """Format a list of raw events."""
    return [format_event(e) for e in raw_events]


# ---- private helpers ----

def _normalise_event_type(val):
    if val and val.lower() in VALID_EVENT_TYPES:
        return val.lower()
    return "page_access"


def _normalise_method(val):
    if val and val.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        return val.upper()
    return None


def _safe_int(val, default):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default
