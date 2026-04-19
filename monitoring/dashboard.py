"""
Monitoring Dashboard — Flask Application
==========================================
Real-time web dashboard for the Autonomous Cyber-Defense System.

Features:
  - Live alert feed from Kafka 'alerts' topic with confidence scores
  - HITL (Human-in-the-Loop) review panel with Approve/Dismiss
  - Blocklist / rate-limit status from enforcement engine data files
  - Audit log viewer
  - System statistics (event counts, detection rates, confidence distribution)
  - Detection mode comparison (static vs adaptive vs ML)
  - Auto-refreshing via JS polling

Usage:
  cd "/home/prasannaa/Projects/big data"
  .venv/bin/python monitoring/dashboard.py
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flask import Flask, jsonify, render_template_string, request
from kafka import KafkaConsumer, KafkaProducer


# =====================================================================
#  Configuration
# =====================================================================

from config.settings import KAFKA_BOOTSTRAP_SERVERS, HITL_CONFIG

KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", KAFKA_BOOTSTRAP_SERVERS)
DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
BLOCKLIST_FILE = os.path.join(DATA_DIR, "blocklist.json")
RATE_LIMITS_FILE = os.path.join(DATA_DIR, "rate_limits.json")
AUDIT_LOG_FILE = os.path.join(DATA_DIR, "audit_log.jsonl")

MAX_ALERTS_BUFFER = 200


# =====================================================================
#  In-memory buffers
# =====================================================================

alerts_buffer: deque[dict] = deque(maxlen=MAX_ALERTS_BUFFER)
mitigation_buffer: deque[dict] = deque(maxlen=MAX_ALERTS_BUFFER)
hitl_pending: dict[str, dict] = {}
hitl_lock = threading.Lock()
_consumer_thread: threading.Thread | None = None
_consumer_running = False

stats = {
    "alerts_received": 0,
    "mitigations_received": 0,
    "hitl_received": 0,
    "hitl_approved": 0,
    "hitl_dismissed": 0,
    "started_at": datetime.now(timezone.utc).isoformat(),
}


def _kafka_consumer_loop():
    """Background thread: consume alerts, mitigations, and HITL items."""
    global _consumer_running
    topics = ["alerts", "mitigation_actions"]
    if HITL_CONFIG.get("enabled", True):
        topics.append("hitl_review")

    try:
        consumer = KafkaConsumer(
            *topics,
            bootstrap_servers=KAFKA_SERVERS,
            group_id="dashboard-consumer",
            auto_offset_reset="latest",
            enable_auto_commit=True,
            value_deserializer=lambda m: json.loads(m.decode()),
            consumer_timeout_ms=2000,
        )
    except Exception as exc:
        print(f"[DASHBOARD] Kafka consumer failed: {exc}")
        _consumer_running = False
        return

    print("[DASHBOARD] Background Kafka consumer started.")
    while _consumer_running:
        try:
            messages = consumer.poll(timeout_ms=1000)
            for tp, records in messages.items():
                for record in records:
                    if tp.topic == "alerts":
                        alerts_buffer.append(record.value)
                        stats["alerts_received"] += 1
                    elif tp.topic == "mitigation_actions":
                        mitigation_buffer.append(record.value)
                        stats["mitigations_received"] += 1
                    elif tp.topic == "hitl_review":
                        msg = record.value
                        alert_id = f"hitl-{msg.get('src_ip', 'x')}-{msg.get('attack_type', 'x')}"
                        with hitl_lock:
                            if alert_id not in hitl_pending:
                                hitl_pending[alert_id] = {
                                    "message": msg,
                                    "received_at": time.time(),
                                    "alert_id": alert_id,
                                }
                                stats["hitl_received"] += 1
        except Exception:
            time.sleep(1)

    consumer.close()
    print("[DASHBOARD] Background Kafka consumer stopped.")


def start_kafka_consumer():
    global _consumer_thread, _consumer_running
    if _consumer_thread and _consumer_thread.is_alive():
        return
    _consumer_running = True
    _consumer_thread = threading.Thread(target=_kafka_consumer_loop, daemon=True)
    _consumer_thread.start()


# =====================================================================
#  Flask app
# =====================================================================

app = Flask(__name__)


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/alerts")
def api_alerts():
    return jsonify(list(alerts_buffer))


@app.route("/api/mitigations")
def api_mitigations():
    return jsonify(list(mitigation_buffer))


@app.route("/api/blocklist")
def api_blocklist():
    try:
        with open(BLOCKLIST_FILE) as f:
            return jsonify(json.load(f))
    except (FileNotFoundError, json.JSONDecodeError):
        return jsonify({})


@app.route("/api/rate_limits")
def api_rate_limits():
    try:
        with open(RATE_LIMITS_FILE) as f:
            return jsonify(json.load(f))
    except (FileNotFoundError, json.JSONDecodeError):
        return jsonify({})


@app.route("/api/audit_log")
def api_audit_log():
    entries = []
    try:
        with open(AUDIT_LOG_FILE) as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    return jsonify(entries[-50:])


@app.route("/api/stats")
def api_stats():
    blocklist_count = 0
    try:
        with open(BLOCKLIST_FILE) as f:
            blocklist_count = len(json.load(f))
    except Exception:
        pass

    rate_limit_count = 0
    try:
        with open(RATE_LIMITS_FILE) as f:
            rate_limit_count = len(json.load(f))
    except Exception:
        pass

    audit_count = 0
    executed_mitigations = 0
    hitl_dismissals_audit = 0
    try:
        with open(AUDIT_LOG_FILE) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                audit_count += 1
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if entry.get("action") == "hitl_dismissed":
                    hitl_dismissals_audit += 1
                    continue

                if entry.get("status") == "executed" or int(entry.get("actions_count", 0) or 0) > 0:
                    executed_mitigations += 1
    except Exception:
        pass

    # De-duplicate incident-like alerts currently in the live buffer.
    # Keyed by source + attack type + window to avoid counting repeated refreshes.
    unique_alert_incidents = len({
        (
            a.get("src_ip", "unknown"),
            a.get("attack_type", "unknown"),
            a.get("window_start") or a.get("alert_time") or "unknown",
        )
        for a in alerts_buffer
    })

    with hitl_lock:
        hitl_count = len(hitl_pending)

    return jsonify({
        **stats,
        "alerts_in_buffer": len(alerts_buffer),
        "mitigations_in_buffer": len(mitigation_buffer),
        "unique_alert_incidents": unique_alert_incidents,
        "executed_mitigations": executed_mitigations,
        # Audit-derived lifetime dismissals (can span restarts and differ from
        # in-memory session counters below).
        "audit_hitl_dismissals": hitl_dismissals_audit,
        "ips_blocked": blocklist_count,
        "rate_limits_active": rate_limit_count,
        "audit_log_entries": audit_count,
        "hitl_pending": hitl_count,
        "current_time": datetime.now(timezone.utc).isoformat(),
    })


@app.route("/api/attack_types")
def api_attack_types():
    from collections import Counter
    counts = Counter()
    for alert in alerts_buffer:
        atype = alert.get("attack_type", "unknown")
        counts[atype] += 1
    return jsonify(dict(counts))


@app.route("/api/alert_timeline")
def api_alert_timeline():
    buckets: dict[str, int] = {}
    for alert in alerts_buffer:
        ts = alert.get("alert_time") or alert.get("window_start", "")
        if not ts:
            continue
        try:
            dt_obj = datetime.fromisoformat(ts)
            bucket_sec = dt_obj.second // 10 * 10
            key = dt_obj.strftime(f"%H:%M:") + f"{bucket_sec:02d}"
            buckets[key] = buckets.get(key, 0) + 1
        except (ValueError, TypeError):
            continue
    sorted_buckets = sorted(buckets.items())[-30:]
    return jsonify({"labels": [b[0] for b in sorted_buckets],
                     "values": [b[1] for b in sorted_buckets]})


@app.route("/api/detection_modes")
def api_detection_modes():
    from collections import Counter
    counts = Counter()
    for alert in alerts_buffer:
        mode = alert.get("detection_mode", "unknown")
        counts[mode] += 1
    return jsonify(dict(counts))


@app.route("/api/confidence_distribution")
def api_confidence_distribution():
    buckets = {f"{i}-{i+9}": 0 for i in range(0, 100, 10)}
    for alert in alerts_buffer:
        score = alert.get("confidence_score")
        if score is not None:
            try:
                bucket = min(90, int(float(score)) // 10 * 10)
                key = f"{bucket}-{bucket+9}"
                buckets[key] = buckets.get(key, 0) + 1
            except (ValueError, TypeError):
                pass
    return jsonify(buckets)


@app.route("/api/mitigation_decisions")
def api_mitigation_decisions():
    from collections import Counter
    counts = Counter()
    for alert in alerts_buffer:
        decision = alert.get("mitigation_decision", "unknown")
        counts[decision] += 1
    return jsonify(dict(counts))


# =====================================================================
#  HITL Review API
# =====================================================================

@app.route("/api/hitl_pending")
def api_hitl_pending():
    with hitl_lock:
        items = []
        now = time.time()
        timeout = HITL_CONFIG.get("review_timeout_minutes", 15) * 60
        for alert_id, data in hitl_pending.items():
            remaining = max(0, timeout - (now - data["received_at"]))
            items.append({
                "alert_id": alert_id,
                "message": data["message"],
                "received_at": data["received_at"],
                "time_remaining_seconds": round(remaining),
            })
    return jsonify(items)


@app.route("/api/hitl_approve/<alert_id>", methods=["POST"])
def api_hitl_approve(alert_id):
    with hitl_lock:
        item = hitl_pending.pop(alert_id, None)
    if not item:
        return jsonify({"status": "error", "message": "Item not found"}), 404
    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_SERVERS,
            value_serializer=lambda v: json.dumps(v).encode(),
        )
        producer.send("mitigation_actions", value=item["message"])
        producer.flush()
        producer.close()
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500
    stats["hitl_approved"] += 1
    return jsonify({"status": "approved", "alert_id": alert_id})


@app.route("/api/hitl_dismiss/<alert_id>", methods=["POST"])
def api_hitl_dismiss(alert_id):
    with hitl_lock:
        item = hitl_pending.pop(alert_id, None)
    if not item:
        return jsonify({"status": "error", "message": "Item not found"}), 404
    audit_entry = {
        "audit_time": datetime.now(timezone.utc).isoformat(),
        "action": "hitl_dismissed",
        "src_ip": item["message"].get("src_ip"),
        "attack_type": item["message"].get("attack_type"),
        "confidence_score": item["message"].get("confidence_score"),
        "reason": "Human analyst dismissed as false positive",
    }
    try:
        with open(AUDIT_LOG_FILE, "a") as f:
            f.write(json.dumps(audit_entry) + "\n")
    except OSError:
        pass
    stats["hitl_dismissed"] += 1
    return jsonify({"status": "dismissed", "alert_id": alert_id})


# =====================================================================
#  HTML Template — Premium Dashboard
# =====================================================================

DASHBOARD_HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberDefense — Autonomous Security Operations</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js"></script>
    <style>
        :root {
            --bg-primary: #060613;
            --bg-secondary: #0c0c24;
            --bg-card: rgba(14, 14, 40, 0.7);
            --bg-card-hover: rgba(20, 20, 55, 0.85);
            --border: rgba(100, 100, 255, 0.12);
            --border-glow: rgba(0, 255, 136, 0.25);
            --accent-green: #00ff88;
            --accent-green-dim: #00cc6a;
            --accent-blue: #4488ff;
            --accent-purple: #8855ff;
            --accent-orange: #ff8844;
            --accent-red: #ff4466;
            --accent-yellow: #ffcc33;
            --text-primary: #e8e8f0;
            --text-secondary: #8888aa;
            --text-dim: #555577;
            --glass: rgba(255, 255, 255, 0.03);
            --glass-border: rgba(255, 255, 255, 0.06);
            --radius: 12px;
            --radius-sm: 8px;
            --shadow: 0 4px 30px rgba(0, 0, 0, 0.4);
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            min-height: 100vh;
            overflow-x: hidden;
        }
        /* ----- Animated background ----- */
        body::before {
            content: '';
            position: fixed; top: 0; left: 0; right: 0; bottom: 0;
            background:
                radial-gradient(ellipse 600px 400px at 15% 10%, rgba(0,255,136,0.04) 0%, transparent 70%),
                radial-gradient(ellipse 500px 500px at 85% 80%, rgba(68,136,255,0.04) 0%, transparent 70%),
                radial-gradient(ellipse 400px 300px at 50% 50%, rgba(136,85,255,0.03) 0%, transparent 70%);
            pointer-events: none; z-index: 0;
        }
        .app { position: relative; z-index: 1; }

        /* ----- Header ----- */
        .header {
            padding: 18px 32px;
            background: linear-gradient(135deg, rgba(14,14,40,0.95) 0%, rgba(6,6,19,0.98) 100%);
            border-bottom: 1px solid var(--border);
            backdrop-filter: blur(20px);
            display: flex; justify-content: space-between; align-items: center;
            position: sticky; top: 0; z-index: 100;
        }
        .header-left { display: flex; align-items: center; gap: 14px; }
        .header-logo {
            width: 38px; height: 38px;
            background: linear-gradient(135deg, var(--accent-green), var(--accent-blue));
            border-radius: 10px; display: flex; align-items: center; justify-content: center;
            font-size: 18px; box-shadow: 0 0 20px rgba(0,255,136,0.2);
        }
        .header h1 {
            font-size: 1.15rem; font-weight: 700; letter-spacing: 1.5px;
            background: linear-gradient(90deg, var(--accent-green), var(--accent-blue));
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .header-sub { font-size: 0.7rem; color: var(--text-dim); letter-spacing: 0.5px; margin-top: 2px; }
        .header-right { display: flex; align-items: center; gap: 16px; }
        .live-dot {
            width: 8px; height: 8px; border-radius: 50%; background: var(--accent-green);
            box-shadow: 0 0 8px var(--accent-green);
            animation: pulse-dot 2s infinite;
        }
        @keyframes pulse-dot {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.5; transform: scale(0.8); }
        }
        .header-time { font-size: 0.78rem; color: var(--text-secondary); font-family: 'JetBrains Mono', monospace; }

        /* ----- Stats bar ----- */
        .stats-bar {
            display: grid; grid-template-columns: repeat(6, 1fr);
            gap: 12px; padding: 18px 32px;
        }
        @media (max-width: 1200px) { .stats-bar { grid-template-columns: repeat(3, 1fr); } }
        @media (max-width: 700px) { .stats-bar { grid-template-columns: repeat(2, 1fr); } }
        .stat-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 16px 18px;
            backdrop-filter: blur(12px);
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            position: relative; overflow: hidden;
        }
        .stat-card::before {
            content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px;
            background: linear-gradient(90deg, transparent, var(--accent-green), transparent);
            opacity: 0; transition: opacity 0.3s;
        }
        .stat-card:hover { transform: translateY(-3px); border-color: var(--border-glow); box-shadow: var(--shadow); }
        .stat-card:hover::before { opacity: 1; }
        .stat-label { font-size: 0.68rem; color: var(--text-dim); text-transform: uppercase; letter-spacing: 1.2px; font-weight: 600; }
        .stat-value {
            font-size: 2rem; font-weight: 800; margin-top: 6px;
            background: linear-gradient(135deg, var(--accent-green), var(--accent-blue));
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .stat-card.warning .stat-value {
            background: linear-gradient(135deg, var(--accent-yellow), var(--accent-orange));
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .stat-card.danger .stat-value {
            background: linear-gradient(135deg, var(--accent-red), var(--accent-orange));
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }

        /* ----- Charts ----- */
        .charts-row {
            display: grid; grid-template-columns: 1fr 1fr 1fr;
            gap: 14px; padding: 0 32px 14px;
        }
        @media (max-width: 1200px) { .charts-row { grid-template-columns: 1fr 1fr; } }
        @media (max-width: 700px) { .charts-row { grid-template-columns: 1fr; } }
        .chart-card {
            background: var(--bg-card); border: 1px solid var(--border);
            border-radius: var(--radius); padding: 18px; backdrop-filter: blur(12px);
            transition: border-color 0.3s;
        }
        .chart-card:hover { border-color: var(--border-glow); }
        .chart-card h3 {
            font-size: 0.72rem; color: var(--text-dim); text-transform: uppercase;
            letter-spacing: 1px; font-weight: 600; margin-bottom: 12px;
        }
        .chart-card canvas { max-height: 200px; }

        /* ----- Panels grid ----- */
        .panels { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; padding: 0 32px 28px; }
        @media (max-width: 1000px) { .panels { grid-template-columns: 1fr; } }

        .panel {
            background: var(--bg-card); border: 1px solid var(--border);
            border-radius: var(--radius); overflow: hidden; max-height: 400px;
            display: flex; flex-direction: column; backdrop-filter: blur(12px);
            transition: border-color 0.3s;
        }
        .panel:hover { border-color: var(--border-glow); }

        .panel.hitl { border-color: rgba(255,204,51,0.25); }
        .panel.hitl:hover { border-color: rgba(255,204,51,0.45); }

        .panel-header {
            padding: 12px 18px;
            background: rgba(255,255,255,0.02);
            border-bottom: 1px solid var(--border);
            display: flex; justify-content: space-between; align-items: center;
        }
        .panel-header-title {
            font-size: 0.78rem; font-weight: 600; letter-spacing: 0.5px;
            display: flex; align-items: center; gap: 8px;
        }
        .panel-header-badge {
            font-size: 0.65rem; font-family: 'JetBrains Mono', monospace;
            color: var(--text-dim);
        }
        .panel-body { overflow-y: auto; padding: 8px 12px; flex: 1; }
        .panel-body::-webkit-scrollbar { width: 4px; }
        .panel-body::-webkit-scrollbar-track { background: transparent; }
        .panel-body::-webkit-scrollbar-thumb { background: var(--border); border-radius: 4px; }

        /* ----- Alert items ----- */
        .alert-item {
            padding: 10px 14px; margin: 5px 0; border-radius: var(--radius-sm);
            border-left: 3px solid; font-size: 0.8rem;
            background: rgba(255,255,255,0.015);
            transition: all 0.2s;
        }
        .alert-item:hover { background: rgba(255,255,255,0.04); transform: translateX(3px); }
        .alert-item.CRITICAL { border-color: var(--accent-red); }
        .alert-item.HIGH { border-color: var(--accent-orange); }
        .alert-item.MEDIUM { border-color: var(--accent-yellow); }
        .alert-item.LOW { border-color: var(--accent-blue); }
        .alert-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .alert-type { font-weight: 600; text-transform: uppercase; font-size: 0.72rem; }
        .alert-item.CRITICAL .alert-type { color: var(--accent-red); }
        .alert-item.HIGH .alert-type { color: var(--accent-orange); }
        .alert-item.MEDIUM .alert-type { color: var(--accent-yellow); }
        .alert-item.LOW .alert-type { color: var(--accent-blue); }
        .alert-desc { color: var(--text-secondary); font-size: 0.75rem; margin-top: 4px; }
        .alert-meta { color: var(--text-dim); font-size: 0.68rem; margin-top: 3px; font-family: 'JetBrains Mono', monospace; }
        .badge {
            display: inline-block; padding: 2px 7px; border-radius: 4px;
            font-size: 0.6rem; font-weight: 700; letter-spacing: 0.3px;
        }
        .badge.CRITICAL { background: rgba(255,68,102,0.15); color: var(--accent-red); }
        .badge.HIGH { background: rgba(255,136,68,0.15); color: var(--accent-orange); }
        .badge.MEDIUM { background: rgba(255,204,51,0.15); color: var(--accent-yellow); }
        .badge.LOW { background: rgba(68,136,255,0.15); color: var(--accent-blue); }
        .confidence-badge {
            font-size: 0.62rem; padding: 2px 6px; border-radius: 4px;
            background: rgba(0,255,136,0.1); color: var(--accent-green);
            font-family: 'JetBrains Mono', monospace; font-weight: 500;
        }
        .decision-badge {
            font-size: 0.58rem; padding: 2px 6px; border-radius: 3px;
            font-weight: 600; letter-spacing: 0.3px;
        }
        .decision-badge.auto_mitigate { background: rgba(0,255,136,0.1); color: var(--accent-green); }
        .decision-badge.hitl_review { background: rgba(255,204,51,0.1); color: var(--accent-yellow); }
        .decision-badge.log_only { background: rgba(68,136,255,0.1); color: var(--accent-blue); }

        /* ----- HITL items ----- */
        .hitl-item {
            padding: 14px 16px; margin: 6px 0; border-radius: var(--radius-sm);
            background: rgba(255,204,51,0.03); border: 1px solid rgba(255,204,51,0.1);
            transition: all 0.2s;
        }
        .hitl-item:hover { background: rgba(255,204,51,0.06); border-color: rgba(255,204,51,0.2); }
        .hitl-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .hitl-desc { color: var(--text-secondary); font-size: 0.75rem; margin-top: 5px; }
        .hitl-timer {
            display: inline-flex; align-items: center; gap: 4px;
            color: var(--accent-orange); font-weight: 600; font-size: 0.72rem;
            font-family: 'JetBrains Mono', monospace; margin-top: 6px;
        }
        .hitl-actions { display: flex; gap: 8px; margin-top: 10px; }
        .btn {
            padding: 6px 16px; border: none; border-radius: 6px; cursor: pointer;
            font-size: 0.72rem; font-weight: 600; font-family: 'Inter', sans-serif;
            transition: all 0.2s; display: flex; align-items: center; gap: 5px;
        }
        .btn-approve {
            background: linear-gradient(135deg, rgba(0,204,106,0.2), rgba(0,204,106,0.1));
            color: var(--accent-green); border: 1px solid rgba(0,255,136,0.2);
        }
        .btn-approve:hover { background: rgba(0,204,106,0.3); transform: scale(1.03); box-shadow: 0 0 15px rgba(0,255,136,0.15); }
        .btn-dismiss {
            background: rgba(255,255,255,0.04);
            color: var(--text-secondary); border: 1px solid var(--border);
        }
        .btn-dismiss:hover { background: rgba(255,68,102,0.1); color: var(--accent-red); border-color: rgba(255,68,102,0.2); }

        /* ----- Blocklist items ----- */
        .blocklist-item {
            display: flex; justify-content: space-between; align-items: center;
            padding: 8px 12px; margin: 3px 0;
            background: rgba(255,68,102,0.03); border-radius: 6px;
            border-left: 3px solid var(--accent-red); font-size: 0.78rem;
        }
        .blocklist-ip { font-family: 'JetBrains Mono', monospace; font-weight: 600; }
        .blocklist-meta { color: var(--text-dim); font-size: 0.68rem; }

        /* ----- Audit items ----- */
        .audit-item {
            padding: 6px 10px; margin: 2px 0;
            background: rgba(255,255,255,0.015); border-radius: 4px;
            font-size: 0.7rem; font-family: 'JetBrains Mono', monospace;
            color: var(--text-secondary); transition: background 0.2s;
        }
        .audit-item:hover { background: rgba(255,255,255,0.04); }

        .empty-state {
            text-align: center; color: var(--text-dim); padding: 35px;
            font-size: 0.82rem; font-weight: 400;
        }
        .empty-icon { font-size: 2rem; margin-bottom: 8px; opacity: 0.4; }
    </style>
</head>
<body>
<div class="app">
    <div class="header">
        <div class="header-left">
            <div class="header-logo">🛡</div>
            <div>
                <h1>CYBERDEFENSE SOC</h1>
                <div class="header-sub">Autonomous Security Operations Center</div>
            </div>
        </div>
        <div class="header-right">
            <div class="live-dot"></div>
            <div class="header-time" id="status">Connecting...</div>
        </div>
    </div>

    <div class="stats-bar" id="stats-bar">
        <div class="stat-card"><div class="stat-label">Unique Alerts (Buffer)</div><div class="stat-value" id="s-alerts">0</div></div>
        <div class="stat-card"><div class="stat-label">Executed Mitigations</div><div class="stat-value" id="s-mitigations">0</div></div>
        <div class="stat-card danger"><div class="stat-label">IPs Blocked</div><div class="stat-value" id="s-blocked">0</div></div>
        <div class="stat-card"><div class="stat-label">Rate Limits</div><div class="stat-value" id="s-ratelimits">0</div></div>
        <div class="stat-card"><div class="stat-label">Audit Entries</div><div class="stat-value" id="s-audit">0</div></div>
        <div class="stat-card warning"><div class="stat-label">HITL Pending</div><div class="stat-value" id="s-hitl">0</div></div>
    </div>

    <div class="charts-row">
        <div class="chart-card"><h3>Alert Timeline (10s buckets)</h3><canvas id="timelineChart"></canvas></div>
        <div class="chart-card"><h3>Attack Type Distribution</h3><canvas id="attackTypeChart"></canvas></div>
        <div class="chart-card"><h3>Detection Mode Performance</h3><canvas id="detectionModeChart"></canvas></div>
    </div>

    <div class="panels">
        <div class="panel hitl">
            <div class="panel-header">
                <div class="panel-header-title">🔍 HITL Review Queue</div>
                <div class="panel-header-badge" id="hitl-count"></div>
            </div>
            <div class="panel-body" id="hitl-list">
                <div class="empty-state"><div class="empty-icon">✓</div>No items pending analyst review</div>
            </div>
        </div>

        <div class="panel">
            <div class="panel-header">
                <div class="panel-header-title">🚨 Live Alert Feed</div>
                <div class="panel-header-badge" id="alert-count"></div>
            </div>
            <div class="panel-body" id="alerts-list">
                <div class="empty-state"><div class="empty-icon">📡</div>Waiting for alerts...</div>
            </div>
        </div>

        <div class="panel">
            <div class="panel-header">
                <div class="panel-header-title">🚫 Active IP Blocklist</div>
                <div class="panel-header-badge" id="block-count"></div>
            </div>
            <div class="panel-body" id="blocklist">
                <div class="empty-state"><div class="empty-icon">🔓</div>No IPs currently blocked</div>
            </div>
        </div>

        <div class="panel">
            <div class="panel-header">
                <div class="panel-header-title">📋 Audit Trail</div>
                <div class="panel-header-badge" id="audit-count"></div>
            </div>
            <div class="panel-body" id="audit-log">
                <div class="empty-state"><div class="empty-icon">📝</div>No audit entries yet</div>
            </div>
        </div>

        <div class="panel">
            <div class="panel-header">
                <div class="panel-header-title">⚠️ Rate Limited IPs</div>
                <div class="panel-header-badge" id="rl-count"></div>
            </div>
            <div class="panel-body" id="rate-limits">
                <div class="empty-state"><div class="empty-icon">🚦</div>No rate limits active</div>
            </div>
        </div>
    </div>
</div>

<script>
    const API_INTERVAL = 3000;
    const ATTACK_COLORS = {
        brute_force:'#ff8844', dos:'#ff4466', port_scan:'#4488ff', web_scan:'#ffcc33',
        privilege_escalation:'#8855ff', anomaly_unknown:'#00ccff', ml_anomaly:'#cc44ff',
        slow_loris:'#ff6688', credential_stuffing:'#88ff66', sql_injection:'#ff6633', api_abuse:'#33ccff',
    };
    const MODE_COLORS = {
        static_threshold:'#00ff88', adaptive_threshold:'#ff8844', anomaly_zscore:'#4488ff', isolation_forest:'#8855ff',
    };
    const chartTextColor = '#8888aa';
    const chartGridColor = 'rgba(100,100,255,0.06)';
    Chart.defaults.color = chartTextColor;

    const timelineCtx = document.getElementById('timelineChart').getContext('2d');
    const timelineChart = new Chart(timelineCtx, {
        type:'line',
        data:{labels:[], datasets:[{label:'Alerts', data:[],
            borderColor:'#00ff88', backgroundColor:'rgba(0,255,136,0.08)',
            fill:true, tension:0.4, pointRadius:3, pointBackgroundColor:'#00ff88',
            borderWidth:2}]},
        options:{responsive:true, maintainAspectRatio:false,
            scales:{x:{ticks:{color:chartTextColor,maxRotation:45,font:{size:9}},grid:{color:chartGridColor}},
                    y:{beginAtZero:true,ticks:{color:chartTextColor},grid:{color:chartGridColor}}},
            plugins:{legend:{display:false}}}
    });
    const attackCtx = document.getElementById('attackTypeChart').getContext('2d');
    const attackChart = new Chart(attackCtx, {
        type:'doughnut',
        data:{labels:[],datasets:[{data:[],backgroundColor:Object.values(ATTACK_COLORS),
            borderColor:'rgba(6,6,19,0.8)',borderWidth:2}]},
        options:{responsive:true,maintainAspectRatio:false,
            plugins:{legend:{position:'right',labels:{color:chartTextColor,padding:6,font:{size:9},
                boxWidth:10,boxHeight:10}}},
            cutout:'60%'}
    });
    const modeCtx = document.getElementById('detectionModeChart').getContext('2d');
    const modeChart = new Chart(modeCtx, {
        type:'bar',
        data:{labels:[],datasets:[{label:'Detections',data:[],
            backgroundColor:Object.values(MODE_COLORS),borderColor:'transparent',borderWidth:0,
            borderRadius:4}]},
        options:{responsive:true,maintainAspectRatio:false,indexAxis:'y',
            scales:{x:{beginAtZero:true,ticks:{color:chartTextColor},grid:{color:chartGridColor}},
                    y:{ticks:{color:'#ccccdd',font:{size:10}},grid:{display:false}}},
            plugins:{legend:{display:false}}}
    });

    async function fetchJSON(url){try{const r=await fetch(url);return await r.json();}catch{return null;}}
    function fmtTime(iso){if(!iso)return'';return new Date(iso).toLocaleTimeString();}

    async function updateStats(){
        const s=await fetchJSON('/api/stats');if(!s)return;
        document.getElementById('s-alerts').textContent=s.unique_alert_incidents||0;
        document.getElementById('s-mitigations').textContent=s.executed_mitigations||0;
        document.getElementById('s-blocked').textContent=s.ips_blocked||0;
        document.getElementById('s-ratelimits').textContent=s.rate_limits_active||0;
        document.getElementById('s-audit').textContent=s.audit_log_entries||0;
        document.getElementById('s-hitl').textContent=s.hitl_pending||0;
        document.getElementById('status').textContent='LIVE · '+new Date().toLocaleTimeString();
    }
    async function updateTimeline(){
        const d=await fetchJSON('/api/alert_timeline');if(!d)return;
        timelineChart.data.labels=d.labels;timelineChart.data.datasets[0].data=d.values;
        timelineChart.update('none');
    }
    async function updateAttackTypes(){
        const d=await fetchJSON('/api/attack_types');if(!d)return;
        const l=Object.keys(d),v=Object.values(d);
        attackChart.data.labels=l.map(x=>x.replace(/_/g,' '));
        attackChart.data.datasets[0].data=v;
        attackChart.data.datasets[0].backgroundColor=l.map(x=>ATTACK_COLORS[x]||'#888888');
        attackChart.update('none');
    }
    async function updateDetectionModes(){
        const d=await fetchJSON('/api/detection_modes');if(!d)return;
        const l=Object.keys(d),v=Object.values(d);
        modeChart.data.labels=l.map(x=>x.replace(/_/g,' '));
        modeChart.data.datasets[0].data=v;
        modeChart.data.datasets[0].backgroundColor=l.map(x=>MODE_COLORS[x]||'#888888');
        modeChart.update('none');
    }
    async function updateAlerts(){
        const alerts=await fetchJSON('/api/alerts');if(!alerts)return;
        const el=document.getElementById('alerts-list');
        document.getElementById('alert-count').textContent=alerts.length+' alerts';
        if(!alerts.length){el.innerHTML='<div class="empty-state"><div class="empty-icon">📡</div>Waiting for alerts...</div>';return;}
        el.innerHTML=alerts.slice().reverse().slice(0,50).map(a=>`
            <div class="alert-item ${a.severity||''}">
                <div class="alert-top">
                    <span class="alert-type">${a.attack_type||'unknown'}</span>
                    <span class="badge ${a.severity||''}">${a.severity||'?'}</span>
                    ${a.confidence_score!=null?`<span class="confidence-badge">${a.confidence_score}%</span>`:''}
                    ${a.mitigation_decision?`<span class="decision-badge ${a.mitigation_decision}">${a.mitigation_decision.replace(/_/g,' ')}</span>`:''}
                </div>
                <div class="alert-desc">${a.description||''}</div>
                <div class="alert-meta">${a.src_ip||'?'} · ${a.detection_mode||'rule'} · ${fmtTime(a.window_start)}</div>
            </div>`).join('');
    }
    async function updateHITL(){
        const items=await fetchJSON('/api/hitl_pending');if(!items)return;
        const el=document.getElementById('hitl-list');
        document.getElementById('hitl-count').textContent=items.length+' pending';
        if(!items.length){el.innerHTML='<div class="empty-state"><div class="empty-icon">✓</div>No items pending analyst review</div>';return;}
        el.innerHTML=items.map(item=>{
            const m=item.message,mins=Math.floor(item.time_remaining_seconds/60),secs=item.time_remaining_seconds%60;
            return `<div class="hitl-item">
                <div class="hitl-top">
                    <span class="alert-type" style="color:var(--accent-yellow)">${m.attack_type||'?'}</span>
                    <span class="badge ${m.severity||''}">${m.severity||'?'}</span>
                    <span class="confidence-badge">${m.confidence_score||'?'}%</span>
                    <span style="font-family:'JetBrains Mono';font-size:0.7rem;color:var(--text-dim)">${m.src_ip||'?'}</span>
                </div>
                <div class="hitl-desc">${m.description||''}</div>
                <div class="hitl-timer">⏱ Auto-escalation in ${mins}m ${secs}s</div>
                <div class="hitl-actions">
                    <button class="btn btn-approve" onclick="hitlAction('${item.alert_id}','approve')">✓ Approve Mitigation</button>
                    <button class="btn btn-dismiss" onclick="hitlAction('${item.alert_id}','dismiss')">✗ Dismiss (False Positive)</button>
                </div>
            </div>`;}).join('');
    }
    async function hitlAction(alertId,action){
        const r=await fetch(`/api/hitl_${action}/${alertId}`,{method:'POST'});
        if(r.ok){updateHITL();updateStats();}
    }
    async function updateBlocklist(){
        const bl=await fetchJSON('/api/blocklist');if(!bl)return;
        const el=document.getElementById('blocklist'),entries=Object.entries(bl);
        document.getElementById('block-count').textContent=entries.length+' IPs';
        if(!entries.length){el.innerHTML='<div class="empty-state"><div class="empty-icon">🔓</div>No IPs currently blocked</div>';return;}
        el.innerHTML=entries.map(([ip,info])=>`
            <div class="blocklist-item">
                <span class="blocklist-ip">${ip}</span>
                <span class="blocklist-meta">Expires ${fmtTime(info.expires_at)} (${info.duration_minutes}min)</span>
            </div>`).join('');
    }
    async function updateAuditLog(){
        const log=await fetchJSON('/api/audit_log');if(!log)return;
        const el=document.getElementById('audit-log');
        document.getElementById('audit-count').textContent=log.length+' entries';
        if(!log.length){el.innerHTML='<div class="empty-state"><div class="empty-icon">📝</div>No audit entries yet</div>';return;}
        el.innerHTML=log.slice().reverse().slice(0,30).map(e=>{
            const reason = e.reason || e.action || e.playbook_name || e.status || '?';
            const sevColor = {'CRITICAL':'#ff4466','HIGH':'#ff8844','MEDIUM':'#ffcc33','LOW':'#4488ff'}[e.severity]||'#888';
            return `<div class="audit-item" style="border-left:3px solid ${sevColor};padding-left:10px;">
                <span style="color:${sevColor};font-weight:600;">${e.severity||'?'}</span> · 
                <span style="color:#00ff88;">${e.src_ip||'?'}</span> · 
                ${e.attack_type||'?'} · 
                <span style="color:#e8e8f0;">${reason}</span> · 
                <span style="color:#555;">${fmtTime(e.audit_time)}</span>
            </div>`;
        }).join('');
    }
    async function updateRateLimits(){
        const rl=await fetchJSON('/api/rate_limits');if(!rl)return;
        const el=document.getElementById('rate-limits'),entries=Object.entries(rl);
        document.getElementById('rl-count').textContent=entries.length+' active';
        if(!entries.length){el.innerHTML='<div class="empty-state"><div class="empty-icon">🚦</div>No rate limits active</div>';return;}
        el.innerHTML=entries.map(([ip,info])=>`
            <div class="blocklist-item" style="border-color:var(--accent-yellow);background:rgba(255,204,51,0.03);">
                <span class="blocklist-ip">${ip}</span>
                <span class="blocklist-meta">${info.requests_per_minute} req/min · Since ${fmtTime(info.applied_at)}</span>
            </div>`).join('');
    }
    async function pollAll(){
        await Promise.all([updateStats(),updateAlerts(),updateBlocklist(),updateRateLimits(),
            updateAuditLog(),updateHITL(),updateTimeline(),updateAttackTypes(),updateDetectionModes()]);
    }
    pollAll(); setInterval(pollAll,API_INTERVAL);
</script>
</body>
</html>
"""


# =====================================================================
#  Entry point
# =====================================================================

if __name__ == "__main__":
    start_kafka_consumer()
    print("=" * 65)
    print("  CYBER-DEFENSE MONITORING DASHBOARD")
    print("=" * 65)
    print(f"  URL              : http://localhost:5000")
    print(f"  Kafka servers    : {KAFKA_SERVERS}")
    print(f"  Alert buffer     : {MAX_ALERTS_BUFFER}")
    print(f"  HITL enabled     : {HITL_CONFIG.get('enabled', True)}")
    print("=" * 65)
    app.run(host="0.0.0.0", port=5000, debug=False)
