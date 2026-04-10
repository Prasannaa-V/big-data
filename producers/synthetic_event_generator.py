"""
Synthetic Security Event Generator
===================================
Generates realistic security events (normal + attack traffic) and
publishes them to the 'security_events' Kafka topic.

Attack scenarios:
  - Brute-force login attempts
  - Port scanning
  - DoS / high-rate flooding
  - Web directory scanning (404 storms)
  - Privilege escalation attempts

Usage:
  python producers/synthetic_event_generator.py [--eps 30] [--attack-ratio 0.3] [--duration 300]
"""

import argparse
import json
import random
import sys
import time
import uuid
import os
from datetime import datetime, timezone

from kafka import KafkaProducer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import KAFKA_BOOTSTRAP_SERVERS
from producers.json_formatter import format_event


# =====================================================================
#   Constants
# =====================================================================

NORMAL_USERS = [f"user_{i}" for i in range(1, 51)]
ATTACKER_IPS = [
    "192.168.1.100", "10.0.0.50", "172.16.0.99",
    "203.0.113.42", "198.51.100.77",
]
NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 30)]

SENSITIVE_ENDPOINTS = ["/admin", "/api/config", "/admin/users", "/db/export"]
NORMAL_ENDPOINTS = [
    "/", "/home", "/about", "/api/data", "/login",
    "/dashboard", "/profile", "/settings", "/api/users", "/help",
]

USER_AGENTS_NORMAL = [
    "Mozilla/5.0 (Linux; Android 10)",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
]
USER_AGENTS_ATTACK = [
    "curl/7.68.0",
    "python-requests/2.28.0",
    "Nikto/2.1.6",
    "sqlmap/1.5",
    "Nmap Scripting Engine",
    "gobuster/3.1",
]

WEB_SCAN_PATHS = [
    "/wp-admin", "/phpmyadmin", "/.env", "/backup.sql",
    "/config.yml", "/debug", "/test", "/shell.php",
    "/.git/config", "/wp-login.php", "/xmlrpc.php",
    "/server-status", "/actuator", "/api/swagger.json",
    "/robots.txt", "/.well-known/security.txt",
]

# Modern attack payloads for SQL injection simulation
SQLI_ENDPOINTS = [
    "/search?q=1'+OR+1=1--",
    "/login?user=admin'--",
    "/api/users?id=1+UNION+SELECT+*+FROM+users--",
    "/products?category=1;+DROP+TABLE+users--",
    "/search?q='+OR+'1'='1",
    "/api/data?filter=1'+AND+(SELECT+COUNT(*)+FROM+information_schema.tables)>0--",
    "/login?user=admin'+OR+'x'='x",
    "/api/v1/search?term=%27%3B+SELECT+*+FROM+admin--%20",
]

# API abuse paths for enumeration/fuzzing simulation
API_ABUSE_PATHS = [
    "/api/v1/users/1", "/api/v1/users/2", "/api/v1/users/3",
    "/api/v1/users/999", "/api/v1/users/admin",
    "/api/v1/config", "/api/v1/debug", "/api/v1/internal",
    "/api/v2/users?page=1", "/api/v2/users?page=999999",
    "/api/v1/tokens", "/api/v1/secrets", "/api/v1/keys",
]

# Leaked credential database simulation
LEAKED_CREDENTIALS = [
    (f"leaked_user_{i}", f"password{i}123") for i in range(1, 101)
]


# =====================================================================
#   Event generators
# =====================================================================

def _ts():
    """Current UTC timestamp as ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def generate_normal_event() -> dict:
    """Generate a benign security event."""
    event_type = random.choices(
        ["login_success", "page_access", "api_call"],
        weights=[0.15, 0.60, 0.25],
    )[0]

    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  event_type,
        "src_ip":      random.choice(NORMAL_IPS),
        "dst_port":    random.choice([80, 443, 8080]),
        "username":    random.choice(NORMAL_USERS),
        "http_method": random.choice(["GET", "POST"]),
        "endpoint":    random.choice(NORMAL_ENDPOINTS),
        "status_code": random.choices([200, 200, 200, 301, 304], weights=[5, 3, 2, 1, 1])[0],
        "user_agent":  random.choice(USER_AGENTS_NORMAL),
        "bytes_sent":  random.randint(200, 5000),
        "protocol":    "HTTPS",
        "label":       "normal",
    })


def generate_brute_force_event(src_ip: str | None = None) -> dict:
    """Simulate repeated failed login attempts from a single IP."""
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "login_failure",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    443,
        "username":    random.choice(NORMAL_USERS),
        "http_method": "POST",
        "endpoint":    "/login",
        "status_code": 401,
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(100, 300),
        "protocol":    "HTTPS",
        "label":       "brute_force",
    })


def generate_port_scan_event(src_ip: str | None = None) -> dict:
    """Simulate port scanning — connections across many ports."""
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "connection_attempt",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    random.randint(1, 65535),
        "username":    None,
        "http_method": None,
        "endpoint":    None,
        "status_code": random.choice([0, 403, 404]),
        "user_agent":  None,
        "bytes_sent":  random.randint(40, 80),
        "protocol":    "TCP",
        "label":       "port_scan",
    })


def generate_dos_event(src_ip: str | None = None) -> dict:
    """Simulate high-rate request flood (DoS)."""
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "page_access",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    80,
        "username":    None,
        "http_method": "GET",
        "endpoint":    random.choice(NORMAL_ENDPOINTS),
        "status_code": random.choice([200, 503, 503]),
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(50, 200),
        "protocol":    "HTTP",
        "label":       "dos",
    })


def generate_web_scan_event(src_ip: str | None = None) -> dict:
    """Simulate web directory / vulnerability scanning (lots of 404s)."""
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "page_access",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    80,
        "username":    None,
        "http_method": "GET",
        "endpoint":    random.choice(WEB_SCAN_PATHS),
        "status_code": 404,
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(50, 150),
        "protocol":    "HTTP",
        "label":       "web_scan",
    })


def generate_privilege_escalation_event(src_ip: str | None = None) -> dict:
    """Simulate repeated access to admin / sensitive endpoints."""
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "page_access",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    443,
        "username":    random.choice(NORMAL_USERS),
        "http_method": random.choice(["GET", "POST"]),
        "endpoint":    random.choice(SENSITIVE_ENDPOINTS),
        "status_code": random.choice([200, 403]),
        "user_agent":  random.choice(USER_AGENTS_NORMAL + USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(100, 400),
        "protocol":    "HTTPS",
        "label":       "privilege_escalation",
    })


# =====================================================================
#   Modern attack generators
# =====================================================================

def generate_slow_loris_event(src_ip: str | None = None) -> dict:
    """
    Simulate slow loris attack — low-and-slow DoS.
    Small number of long-lived connections with tiny payloads
    that stay below rate thresholds. Designed to test ML detection.
    """
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "page_access",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    80,
        "username":    None,
        "http_method": "GET",
        "endpoint":    random.choice(NORMAL_ENDPOINTS),
        "status_code": random.choice([200, 200, 408, 408]),  # 408 Request Timeout
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(1, 10),  # Tiny payload
        "protocol":    "HTTP",
        "label":       "slow_loris",
    })


def generate_credential_stuffing_event(src_ip: str | None = None) -> dict:
    """
    Simulate credential stuffing — uses many unique username/password
    combos from a 'leaked database'. Unlike brute force (one user,
    many passwords), this uses many unique users.
    """
    user, _ = random.choice(LEAKED_CREDENTIALS)
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "login_failure",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    443,
        "username":    user,
        "http_method": "POST",
        "endpoint":    "/login",
        "status_code": random.choice([401, 401, 401, 403]),
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(200, 500),
        "protocol":    "HTTPS",
        "label":       "credential_stuffing",
    })


def generate_sql_injection_event(src_ip: str | None = None) -> dict:
    """
    Simulate SQL injection attacks — sends requests with SQLi
    payloads in endpoints. Generates 200/500 mixed status codes
    to simulate both successful and blocked attempts.
    """
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "page_access",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    443,
        "username":    None,
        "http_method": random.choice(["GET", "POST"]),
        "endpoint":    random.choice(SQLI_ENDPOINTS),
        "status_code": random.choice([200, 200, 500, 500, 403]),
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(100, 2000),
        "protocol":    "HTTPS",
        "label":       "sql_injection",
    })


def generate_api_abuse_event(src_ip: str | None = None) -> dict:
    """
    Simulate API abuse — excessive calls to API endpoints with
    suspicious patterns (enumeration, parameter fuzzing, accessing
    internal/debug endpoints).
    """
    return format_event({
        "event_id":    str(uuid.uuid4()),
        "timestamp":   _ts(),
        "event_type":  "api_call",
        "src_ip":      src_ip or random.choice(ATTACKER_IPS),
        "dst_port":    443,
        "username":    None,
        "http_method": random.choice(["GET", "GET", "POST", "DELETE"]),
        "endpoint":    random.choice(API_ABUSE_PATHS),
        "status_code": random.choice([200, 200, 401, 403, 404, 429]),
        "user_agent":  random.choice(USER_AGENTS_ATTACK),
        "bytes_sent":  random.randint(50, 1000),
        "protocol":    "HTTPS",
        "label":       "api_abuse",
    })


# =====================================================================
#   Attack scenario orchestrator
# =====================================================================

ATTACK_GENERATORS = {
    "brute_force":          generate_brute_force_event,
    "port_scan":            generate_port_scan_event,
    "dos":                  generate_dos_event,
    "web_scan":             generate_web_scan_event,
    "privilege_escalation": generate_privilege_escalation_event,
    "slow_loris":           generate_slow_loris_event,
    "credential_stuffing":  generate_credential_stuffing_event,
    "sql_injection":        generate_sql_injection_event,
    "api_abuse":            generate_api_abuse_event,
}

# Relative weights for each attack type when selecting randomly
ATTACK_WEIGHTS = {
    "brute_force":          25,
    "port_scan":            10,
    "dos":                  20,
    "web_scan":             15,
    "privilege_escalation": 10,
    "slow_loris":           5,
    "credential_stuffing":  5,
    "sql_injection":        5,
    "api_abuse":            5,
}


def _pick_attack() -> tuple[str, callable]:
    """Weighted random selection of an attack generator."""
    names = list(ATTACK_GENERATORS.keys())
    weights = [ATTACK_WEIGHTS[n] for n in names]
    chosen = random.choices(names, weights=weights, k=1)[0]
    return chosen, ATTACK_GENERATORS[chosen]


# =====================================================================
#   Kafka producer loop
# =====================================================================

def _on_send_success(record_metadata):
    """Callback for successful sends (used for debug stats)."""
    pass


def _on_send_error(excp):
    """Callback for failed sends."""
    print(f"  [ERROR] Kafka send failed: {excp}")


def run_producer(
    events_per_second: int = 50,
    attack_probability: float = 0.25,
    duration_seconds: int | None = None,
    burst_enabled: bool = True,
):
    """
    Main producer loop.

    Parameters
    ----------
    events_per_second : int
        Target steady-state throughput.
    attack_probability : float
        Fraction of events that are attacks (0.0–1.0).
    duration_seconds : int | None
        Run duration in seconds. None = run until Ctrl+C.
    burst_enabled : bool
        If True, periodically inject short attack bursts to simulate
        realistic attack scenarios that trigger windowed detection.
    """
    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        key_serializer=lambda k: k.encode("utf-8") if k else None,
        acks="all",
        retries=3,
        linger_ms=5,
        batch_size=16384,
        compression_type="gzip",
    )

    topic = "security_events"
    total_sent = 0
    attack_count = 0
    normal_count = 0
    start_time = time.time()
    interval = 1.0 / events_per_second

    # Burst state
    burst_active = False
    burst_end_time = 0
    burst_type = ""
    burst_ip = ""
    next_burst_time = start_time + random.uniform(15, 30)

    print("=" * 60)
    print("  SYNTHETIC SECURITY EVENT PRODUCER")
    print("=" * 60)
    print(f"  Target rate : {events_per_second} events/sec")
    print(f"  Attack ratio: {attack_probability:.0%}")
    print(f"  Duration    : {duration_seconds or 'infinite'}s")
    print(f"  Bursts      : {'enabled' if burst_enabled else 'disabled'}")
    print(f"  Topic       : {topic}")
    print("=" * 60)

    try:
        while True:
            now = time.time()
            elapsed = now - start_time

            # Check duration limit
            if duration_seconds and elapsed >= duration_seconds:
                break

            # --- Burst logic ---
            if burst_enabled and not burst_active and now >= next_burst_time:
                burst_type, _ = _pick_attack()
                burst_ip = random.choice(ATTACKER_IPS)
                burst_active = True
                burst_end_time = now + random.uniform(5, 15)
                print(f"\n  ⚡ BURST START: {burst_type} from {burst_ip}")

            if burst_active and now >= burst_end_time:
                print(f"  ⚡ BURST END:   {burst_type} from {burst_ip}")
                burst_active = False
                next_burst_time = now + random.uniform(20, 45)

            # --- Generate event ---
            if burst_active:
                # During burst: 80% attack events of burst type
                if random.random() < 0.80:
                    gen = ATTACK_GENERATORS[burst_type]
                    event = gen(src_ip=burst_ip)
                    attack_count += 1
                else:
                    event = generate_normal_event()
                    normal_count += 1
            elif random.random() < attack_probability:
                _, gen = _pick_attack()
                attacker_ip = random.choice(ATTACKER_IPS)
                event = gen(src_ip=attacker_ip)
                attack_count += 1
            else:
                event = generate_normal_event()
                normal_count += 1

            # --- Publish ---
            key = event["src_ip"]
            future = producer.send(topic, key=key, value=event)
            future.add_callback(_on_send_success)
            future.add_errback(_on_send_error)
            total_sent += 1

            # --- Progress logging ---
            if total_sent % 500 == 0:
                rate = total_sent / elapsed if elapsed > 0 else 0
                atk_pct = (attack_count / total_sent * 100) if total_sent else 0
                print(
                    f"  [{total_sent:>7,} sent | {rate:6.1f} evt/s | "
                    f"atk {atk_pct:4.1f}% | "
                    f"last: {event['label']:<22} | "
                    f"ip: {event['src_ip']}]"
                )

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\n\n  [INTERRUPTED] Shutting down producer...")
    finally:
        producer.flush()
        producer.close()
        elapsed = time.time() - start_time
        print()
        print("=" * 60)
        print("  PRODUCER SUMMARY")
        print("=" * 60)
        print(f"  Total events : {total_sent:,}")
        print(f"  Normal       : {normal_count:,}")
        print(f"  Attack       : {attack_count:,}")
        print(f"  Duration     : {elapsed:.1f}s")
        print(f"  Avg rate     : {total_sent / elapsed:.1f} events/s" if elapsed > 0 else "")
        print("=" * 60)


# =====================================================================
#   CLI entry point
# =====================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Synthetic Security Event Generator for Kafka"
    )
    parser.add_argument(
        "--eps", type=int, default=30,
        help="Events per second (default: 30)",
    )
    parser.add_argument(
        "--attack-ratio", type=float, default=0.30,
        help="Fraction of attack events (default: 0.30)",
    )
    parser.add_argument(
        "--duration", type=int, default=None,
        help="Duration in seconds (default: infinite)",
    )
    parser.add_argument(
        "--no-bursts", action="store_true",
        help="Disable periodic attack bursts",
    )
    args = parser.parse_args()

    run_producer(
        events_per_second=args.eps,
        attack_probability=args.attack_ratio,
        duration_seconds=args.duration,
        burst_enabled=not args.no_bursts,
    )


if __name__ == "__main__":
    main()
