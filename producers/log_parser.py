"""
Log Parser — converts raw log lines from various security data sources
(web server logs, auth logs, firewall logs) into intermediate dicts
that the JSON Formatter can normalise.

Supports:
  1. Apache / Nginx Combined Log Format
  2. Auth log (sshd style)
  3. Firewall / IDS CSV format
  4. Pre-formatted JSON (pass-through)
"""

import json
import re
from datetime import datetime, timezone


# ---------- 1. Apache / Nginx Combined Log Format ----------
# Example:
#   192.168.1.5 - frank [10/Oct/2023:13:55:36 -0700] "GET /home HTTP/1.1" 200 2326 "-" "Mozilla/5.0..."

_COMBINED_RE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<endpoint>\S+) \S+" '
    r'(?P<status>\d{3}) (?P<bytes>\d+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?'
)

_APACHE_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_web_log(line: str) -> dict | None:
    """Parse an Apache/Nginx combined-format log line."""
    m = _COMBINED_RE.match(line.strip())
    if not m:
        return None

    g = m.groupdict()
    try:
        ts = datetime.strptime(g["time"], _APACHE_TIME_FMT).astimezone(timezone.utc)
    except ValueError:
        ts = datetime.now(timezone.utc)

    status = int(g["status"])
    endpoint = g["endpoint"]

    # Infer event type
    if endpoint == "/login" and status == 401:
        event_type = "login_failure"
    elif endpoint == "/login" and status in (200, 302):
        event_type = "login_success"
    else:
        event_type = "page_access"

    return {
        "timestamp":   ts.isoformat(),
        "event_type":  event_type,
        "src_ip":      g["ip"],
        "dst_port":    80,
        "username":    g["user"] if g["user"] != "-" else None,
        "http_method": g["method"],
        "endpoint":    endpoint,
        "status_code": status,
        "user_agent":  g.get("agent"),
        "bytes_sent":  int(g["bytes"]),
        "protocol":    "HTTP",
        "label":       "unknown",       # label unknown until detection
    }


# ---------- 2. Auth / sshd Log ----------
# Example:
#   Feb 28 14:22:01 server sshd[12345]: Failed password for user1 from 10.0.0.5 port 22 ssh2

_AUTH_FAIL_RE = re.compile(
    r'(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+\S+\s+sshd\[\d+\]:\s+'
    r'Failed password for (?:invalid user )?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)'
)

_AUTH_OK_RE = re.compile(
    r'(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+\S+\s+sshd\[\d+\]:\s+'
    r'Accepted (?:password|publickey) for (?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)'
)


def _parse_syslog_time(month: str, day: str, time_str: str) -> str:
    """Best-effort syslog timestamp → ISO-8601."""
    year = datetime.now().year
    try:
        ts = datetime.strptime(f"{year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
        return ts.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def parse_auth_log(line: str) -> dict | None:
    """Parse an auth/sshd log line (failed or accepted)."""
    m = _AUTH_FAIL_RE.search(line)
    if m:
        g = m.groupdict()
        return {
            "timestamp":  _parse_syslog_time(g["month"], g["day"], g["time"]),
            "event_type": "login_failure",
            "src_ip":     g["ip"],
            "dst_port":   int(g["port"]),
            "username":   g["user"],
            "protocol":   "SSH",
            "label":      "unknown",
        }

    m = _AUTH_OK_RE.search(line)
    if m:
        g = m.groupdict()
        return {
            "timestamp":  _parse_syslog_time(g["month"], g["day"], g["time"]),
            "event_type": "login_success",
            "src_ip":     g["ip"],
            "dst_port":   int(g["port"]),
            "username":   g["user"],
            "protocol":   "SSH",
            "label":      "normal",
        }

    return None


# ---------- 3. Firewall / IDS CSV ----------
# Expected CSV header:
#   timestamp,src_ip,dst_port,protocol,action,reason
# Example:
#   2026-02-28T14:00:00Z,10.0.0.50,443,TCP,DROP,SYN flood detected

def parse_firewall_csv(line: str, has_header: bool = False) -> dict | None:
    """Parse a single CSV line from firewall/IDS export."""
    if has_header:
        return None  # skip header row

    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 5:
        return None

    ts_raw, src_ip, dst_port, protocol, action = parts[:5]
    reason = parts[5] if len(parts) > 5 else ""

    try:
        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).isoformat()
    except ValueError:
        ts = datetime.now(timezone.utc).isoformat()

    event_type = "firewall_alert" if action.upper() in ("DROP", "REJECT", "BLOCK") else "ids_alert"

    return {
        "timestamp":  ts,
        "event_type": event_type,
        "src_ip":     src_ip,
        "dst_port":   int(dst_port) if dst_port.isdigit() else 0,
        "protocol":   protocol.upper(),
        "status_code": 403 if action.upper() in ("DROP", "REJECT", "BLOCK") else 200,
        "user_agent": f"firewall/{action}",
        "bytes_sent": 0,
        "label":      "unknown",
    }


# ---------- 4. JSON pass-through ----------

def parse_json_event(line: str) -> dict | None:
    """Parse a JSON-formatted event line (pass-through)."""
    try:
        return json.loads(line.strip())
    except (json.JSONDecodeError, TypeError):
        return None


# ---------- Universal dispatcher ----------

def parse_line(line: str, source_type: str = "auto") -> dict | None:
    """
    Parse a single log line according to source_type.

    source_type: "web" | "auth" | "firewall" | "json" | "auto"
    In 'auto' mode, tries each parser in order.
    """
    parsers = {
        "web":      parse_web_log,
        "auth":     parse_auth_log,
        "firewall": parse_firewall_csv,
        "json":     parse_json_event,
    }

    if source_type != "auto":
        parser = parsers.get(source_type)
        return parser(line) if parser else None

    # Auto-detect: try each parser
    for parser in parsers.values():
        result = parser(line)
        if result:
            return result

    return None


def parse_file(filepath: str, source_type: str = "auto") -> list[dict]:
    """Parse all lines from a log file, skipping unparseable lines."""
    events = []
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parsed = parse_line(line, source_type)
            if parsed:
                events.append(parsed)
    return events
