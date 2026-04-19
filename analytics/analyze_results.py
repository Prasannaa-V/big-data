#!/usr/bin/env python3
"""
Post-Run Analytics & Visualization (Enhanced)
================================================
Reads data from Kafka topics and local data files to produce:

  1. Attack distribution chart (pie + bar)
  2. Alert timeline (time series)
  3. Top attacked IPs
  4. Severity distribution
  5. Mitigation effectiveness metrics
  6. Pipeline throughput analysis
  7. Confidence score distribution  [NEW]
  8. Detection mode comparison      [NEW]
  9. Mitigation decision breakdown  [NEW]
  10. False positive analysis       [NEW]

Outputs PNG charts to  analytics/output/  and prints a summary report.

Usage:
  cd "/home/prasannaa/Projects/big data"
  .venv/bin/python analytics/analyze_results.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import matplotlib
matplotlib.use("Agg")  # non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np
from kafka import KafkaConsumer


# =====================================================================
#  Configuration
# =====================================================================

KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Color palette
COLORS = {
    "brute_force": "#FF6B35",
    "dos": "#E63946",
    "port_scan": "#457B9D",
    "web_scan": "#F4A261",
    "privilege_escalation": "#9B2226",
    "normal": "#2A9D8F",
    "slow_loris": "#FF6688",
    "credential_stuffing": "#88FF66",
    "sql_injection": "#FF6633",
    "api_abuse": "#33CCFF",
    "anomaly_unknown": "#00CCFF",
    "ml_anomaly": "#CC44FF",
}
SEVERITY_COLORS = {
    "CRITICAL": "#E63946",
    "HIGH": "#FF6B35",
    "MEDIUM": "#F4A261",
    "LOW": "#457B9D",
}
MODE_COLORS = {
    "static_threshold": "#00FF88",
    "adaptive_threshold": "#FF8800",
    "anomaly_zscore": "#44AAFF",
    "isolation_forest": "#CC44FF",
    "supervised_model": "#AA66FF",
}
DECISION_COLORS = {
    "auto_mitigate": "#00FF88",
    "hitl_review": "#FFCC00",
    "log_only": "#6688FF",
}

plt.rcParams.update({
    "figure.facecolor": "#0a0a1a",
    "axes.facecolor": "#111130",
    "axes.edgecolor": "#333366",
    "axes.labelcolor": "#cccccc",
    "text.color": "#cccccc",
    "xtick.color": "#999999",
    "ytick.color": "#999999",
    "grid.color": "#222244",
    "figure.dpi": 150,
    "font.size": 10,
})


# =====================================================================
#  Data collection
# =====================================================================

def consume_topic(topic: str, timeout_ms: int = 8000) -> list[dict]:
    """Consume all messages from a Kafka topic (batch read)."""
    messages = []
    group_id = f"analytics-{topic}-{int(time.time())}"
    try:
        consumer = KafkaConsumer(
            topic,
            bootstrap_servers=KAFKA_SERVERS,
            auto_offset_reset="earliest",
            group_id=group_id,
            value_deserializer=lambda m: json.loads(m.decode()),
        )
        deadline = time.time() + (timeout_ms / 1000) + 5
        empty_polls = 0
        while time.time() < deadline:
            records = consumer.poll(timeout_ms=2000, max_records=5000)
            if not records:
                empty_polls += 1
                if empty_polls >= 3:
                    break
                continue
            empty_polls = 0
            for tp, msgs in records.items():
                for msg in msgs:
                    messages.append(msg.value)
        consumer.close()
    except Exception as exc:
        print(f"  [WARN] Could not read '{topic}': {exc}")
    return messages


def load_jsonl(filepath: str) -> list[dict]:
    entries = []
    try:
        with open(filepath) as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    return entries


def load_json(filepath: str) -> dict:
    try:
        with open(filepath) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


# =====================================================================
#  Analysis functions
# =====================================================================

def analyze_events(events: list[dict]) -> dict:
    labels = Counter()
    event_types = Counter()
    ips = Counter()
    timestamps = []

    for e in events:
        label = e.get("label", "unknown")
        labels[label] += 1
        event_types[e.get("event_type", "unknown")] += 1
        ips[e.get("src_ip", "unknown")] += 1
        ts = e.get("timestamp")
        if ts:
            try:
                timestamps.append(datetime.fromisoformat(ts))
            except (ValueError, TypeError):
                pass

    duration = 0
    if len(timestamps) >= 2:
        timestamps.sort()
        duration = (timestamps[-1] - timestamps[0]).total_seconds()

    return {
        "total": len(events),
        "labels": dict(labels),
        "event_types": dict(event_types),
        "top_ips": dict(ips.most_common(10)),
        "timestamps": timestamps,
        "duration_seconds": duration,
        "throughput_eps": len(events) / duration if duration > 0 else 0,
    }


def analyze_alerts(alerts: list[dict]) -> dict:
    attack_types = Counter()
    severities = Counter()
    ips = Counter()
    detection_modes = Counter()
    confidence_scores = []
    mitigation_decisions = Counter()
    timestamps = []

    for a in alerts:
        attack_types[a.get("attack_type", "unknown")] += 1
        severities[a.get("severity", "unknown")] += 1
        ips[a.get("src_ip", "unknown")] += 1
        detection_mode = a.get("detection_mode", "unknown")
        if detection_mode == "ml_anomaly":
            detection_mode = "supervised_model"
        detection_modes[detection_mode] += 1
        mitigation_decisions[a.get("mitigation_decision", "unknown")] += 1

        cs = a.get("confidence_score")
        if cs is not None:
            try:
                confidence_scores.append(float(cs))
            except (ValueError, TypeError):
                pass

        ts = a.get("alert_time") or a.get("window_start")
        if ts:
            try:
                timestamps.append(datetime.fromisoformat(ts))
            except (ValueError, TypeError):
                pass

    return {
        "total": len(alerts),
        "attack_types": dict(attack_types),
        "severities": dict(severities),
        "top_ips": dict(ips.most_common(10)),
        "detection_modes": dict(detection_modes),
        "confidence_scores": confidence_scores,
        "mitigation_decisions": dict(mitigation_decisions),
        "timestamps": sorted(timestamps),
    }


def analyze_mitigations(audit_log: list[dict], blocklist: dict, rate_limits: dict) -> dict:
    attack_types = Counter()
    hitl_dismissed = 0
    hitl_approved = 0
    for entry in audit_log:
        action = entry.get("action", "")
        if action == "hitl_dismissed":
            hitl_dismissed += 1
        else:
            attack_types[entry.get("attack_type", "unknown")] += 1
            if action == "hitl_approved":
                hitl_approved += 1

    return {
        "total_mitigations": len(audit_log),
        "attack_types_mitigated": dict(attack_types),
        "ips_blocked": len(blocklist),
        "ips_rate_limited": len(rate_limits),
        "blocked_ips": list(blocklist.keys()),
        "rate_limited_ips": list(rate_limits.keys()),
        "hitl_dismissed": hitl_dismissed,
        "hitl_approved": hitl_approved,
    }


# =====================================================================
#  Visualization functions
# =====================================================================

def plot_attack_distribution(event_stats: dict, alert_stats: dict):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("Attack Distribution Analysis", fontsize=16, fontweight="bold", color="#00ff88")

    labels_data = {k: v for k, v in event_stats["labels"].items() if k != "unknown"}
    if labels_data:
        colors = [COLORS.get(k, "#888888") for k in labels_data.keys()]
        wedges, texts, autotexts = ax1.pie(
            labels_data.values(), labels=labels_data.keys(),
            colors=colors, autopct="%1.1f%%", startangle=90,
            textprops={"color": "#cccccc", "fontsize": 8},
        )
        for text in autotexts:
            text.set_color("white")
            text.set_fontweight("bold")
    ax1.set_title("Event Labels (Producer)", fontsize=12, pad=10)

    alert_types = alert_stats.get("attack_types", {})
    if alert_types:
        names = list(alert_types.keys())
        values = list(alert_types.values())
        colors = [COLORS.get(n, "#888888") for n in names]
        bars = ax2.bar(names, values, color=colors, edgecolor="#333366", linewidth=0.5)
        ax2.set_ylabel("Alert Count")
        ax2.set_xlabel("Attack Type")
        ax2.tick_params(axis='x', rotation=30)
        for bar, val in zip(bars, values):
            ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                     str(val), ha="center", va="bottom", fontsize=8, color="#00ff88")
    ax2.set_title("Alerts by Attack Type (Detected)", fontsize=12, pad=10)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "01_attack_distribution.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_severity_distribution(alert_stats: dict):
    fig, ax = plt.subplots(figsize=(8, 5))
    fig.suptitle("Alert Severity Distribution", fontsize=16, fontweight="bold", color="#00ff88")

    sev = alert_stats.get("severities", {})
    if sev:
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        names = [s for s in order if s in sev]
        values = [sev[s] for s in names]
        colors = [SEVERITY_COLORS.get(s, "#888888") for s in names]
        bars = ax.barh(names, values, color=colors, edgecolor="#333366", height=0.5)
        ax.set_xlabel("Count")
        for bar, val in zip(bars, values):
            ax.text(bar.get_width() + 1, bar.get_y() + bar.get_height()/2,
                    str(val), ha="left", va="center", fontsize=10, color="#00ff88")
        ax.invert_yaxis()

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "02_severity_distribution.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_top_ips(alert_stats: dict):
    fig, ax = plt.subplots(figsize=(10, 5))
    fig.suptitle("Top Source IPs by Alert Count", fontsize=16, fontweight="bold", color="#00ff88")

    ips = alert_stats.get("top_ips", {})
    if ips:
        names = list(ips.keys())[:10]
        values = [ips[n] for n in names]
        colors = plt.cm.Reds(np.linspace(0.4, 0.9, len(names)))
        bars = ax.barh(names, values, color=colors, edgecolor="#333366", height=0.6)
        ax.set_xlabel("Alert Count")
        for bar, val in zip(bars, values):
            ax.text(bar.get_width() + 0.5, bar.get_y() + bar.get_height()/2,
                    str(val), ha="left", va="center", fontsize=9, color="#00ff88")
        ax.invert_yaxis()

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "03_top_source_ips.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_alert_timeline(alert_stats: dict):
    fig, ax = plt.subplots(figsize=(12, 5))
    fig.suptitle("Alert Timeline", fontsize=16, fontweight="bold", color="#00ff88")

    timestamps = alert_stats.get("timestamps", [])
    if len(timestamps) >= 2:
        start = timestamps[0]
        bins = defaultdict(int)
        for ts in timestamps:
            bucket = int((ts - start).total_seconds() // 10) * 10
            bins[bucket] += 1

        x = sorted(bins.keys())
        y = [bins[k] for k in x]

        ax.fill_between(x, y, alpha=0.3, color="#00ff88")
        ax.plot(x, y, color="#00ff88", linewidth=2, marker="o", markersize=3)
        ax.set_xlabel("Time (seconds from start)")
        ax.set_ylabel("Alerts per 10s")
        ax.grid(True, alpha=0.3)
    else:
        ax.text(0.5, 0.5, "Insufficient data", ha="center", va="center",
                transform=ax.transAxes, fontsize=14)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "04_alert_timeline.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_mitigation_summary(mitig_stats: dict):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("Mitigation Effectiveness", fontsize=16, fontweight="bold", color="#00ff88")

    mitig_types = mitig_stats.get("attack_types_mitigated", {})
    if mitig_types:
        names = list(mitig_types.keys())
        values = list(mitig_types.values())
        colors = [COLORS.get(n, "#888888") for n in names]
        bars = ax1.bar(names, values, color=colors, edgecolor="#333366")
        ax1.set_ylabel("Mitigations Executed")
        ax1.set_xlabel("Attack Type")
        ax1.tick_params(axis='x', rotation=30)
        for bar, val in zip(bars, values):
            ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.3,
                     str(val), ha="center", va="bottom", fontsize=9, color="#00ff88")
    ax1.set_title("Mitigations by Attack Type", fontsize=12, pad=10)

    blocked = mitig_stats.get("ips_blocked", 0)
    rate_limited = mitig_stats.get("ips_rate_limited", 0)
    categories = ["IPs Blocked", "IPs Rate-Limited"]
    values = [blocked, rate_limited]
    colors = ["#E63946", "#F4A261"]
    bars = ax2.bar(categories, values, color=colors, edgecolor="#333366", width=0.5)
    ax2.set_ylabel("Count")
    for bar, val in zip(bars, values):
        ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.2,
                 str(val), ha="center", va="bottom", fontsize=12, color="#00ff88",
                 fontweight="bold")
    ax2.set_title("Active Enforcement Actions", fontsize=12, pad=10)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "05_mitigation_summary.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_pipeline_throughput(event_stats: dict, alert_stats: dict):
    fig, ax = plt.subplots(figsize=(10, 5))
    fig.suptitle("Pipeline Throughput Analysis", fontsize=16, fontweight="bold", color="#00ff88")

    categories = ["Events\nIngested", "Alerts\nGenerated", "Mitigations\nIssued"]
    events_total = event_stats.get("total", 0)
    alerts_total = alert_stats.get("total", 0)
    duration = event_stats.get("duration_seconds", 1) or 1

    rates = [events_total / duration, alerts_total / duration]
    audit = load_jsonl(os.path.join(DATA_DIR, "audit_log.jsonl"))
    rates.append(len(audit) / duration if duration > 0 else 0)

    colors = ["#2A9D8F", "#FF6B35", "#E63946"]
    bars = ax.bar(categories, rates, color=colors, edgecolor="#333366", width=0.5)
    ax.set_ylabel("Throughput (events/sec)")
    for bar, val in zip(bars, rates):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.1,
                f"{val:.1f}/s", ha="center", va="bottom", fontsize=11, color="#00ff88",
                fontweight="bold")

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "06_pipeline_throughput.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


# =====================================================================
#  NEW: Enhanced visualization functions
# =====================================================================

def plot_confidence_distribution(alert_stats: dict):
    """Chart 7: Histogram of confidence scores across all alerts."""
    fig, ax = plt.subplots(figsize=(10, 5))
    fig.suptitle("Confidence Score Distribution", fontsize=16, fontweight="bold", color="#00ff88")

    scores = alert_stats.get("confidence_scores", [])
    if scores:
        bins = np.arange(0, 110, 10)
        ax.hist(scores, bins=bins, color="#00ff88", edgecolor="#333366", alpha=0.8)
        ax.set_xlabel("Confidence Score (%)")
        ax.set_ylabel("Number of Alerts")
        ax.axvline(x=85, color="#ff4444", linestyle="--", linewidth=2, label="Auto-mitigate (≥85)")
        ax.axvline(x=50, color="#ffcc00", linestyle="--", linewidth=2, label="HITL Review (≥50)")
        ax.legend(facecolor="#111130", edgecolor="#333366")
        ax.grid(True, alpha=0.3)

        avg_score = np.mean(scores)
        ax.text(0.98, 0.95, f"Avg: {avg_score:.1f}%",
                transform=ax.transAxes, ha="right", va="top",
                fontsize=12, color="#00ff88", fontweight="bold",
                bbox=dict(boxstyle="round", facecolor="#111130", edgecolor="#00ff88"))
    else:
        ax.text(0.5, 0.5, "No confidence scores available", ha="center", va="center",
                transform=ax.transAxes, fontsize=14)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "07_confidence_distribution.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_detection_mode_comparison(alert_stats: dict):
    """Chart 8: Bar chart comparing detections by detection mode."""
    fig, ax = plt.subplots(figsize=(10, 5))
    fig.suptitle("Detection Mode Comparison", fontsize=16, fontweight="bold", color="#00ff88")

    modes = alert_stats.get("detection_modes", {})
    ordered_modes = ["static_threshold", "adaptive_threshold", "anomaly_zscore", "isolation_forest", "supervised_model"]
    modes = {mode: int(modes.get(mode, 0)) for mode in ordered_modes}
    if modes:
        names = list(modes.keys())
        values = list(modes.values())
        colors = [MODE_COLORS.get(n, "#888888") for n in names]
        bars = ax.bar(names, values, color=colors, edgecolor="#333366", width=0.6)
        ax.set_ylabel("Number of Detections")
        ax.set_xlabel("Detection Mode")
        ax.tick_params(axis='x', rotation=15)
        for bar, val in zip(bars, values):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5,
                    str(val), ha="center", va="bottom", fontsize=10, color="#00ff88",
                    fontweight="bold")
        ax.grid(True, alpha=0.3, axis='y')
    else:
        ax.text(0.5, 0.5, "No detection mode data", ha="center", va="center",
                transform=ax.transAxes, fontsize=14)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "08_detection_mode_comparison.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_mitigation_decisions(alert_stats: dict):
    """Chart 9: Pie chart of auto-mitigate vs HITL-review vs log-only decisions."""
    fig, ax = plt.subplots(figsize=(8, 5))
    fig.suptitle("Mitigation Decision Distribution", fontsize=16, fontweight="bold", color="#00ff88")

    decisions = alert_stats.get("mitigation_decisions", {})
    decisions = {k: v for k, v in decisions.items() if k != "unknown"}
    if decisions:
        labels = list(decisions.keys())
        values = list(decisions.values())
        colors = [DECISION_COLORS.get(l, "#888888") for l in labels]
        wedges, texts, autotexts = ax.pie(
            values, labels=[l.replace("_", " ") for l in labels],
            colors=colors, autopct="%1.1f%%", startangle=90,
            textprops={"color": "#cccccc", "fontsize": 10},
        )
        for text in autotexts:
            text.set_color("white")
            text.set_fontweight("bold")
    else:
        ax.text(0.5, 0.5, "No decision data", ha="center", va="center",
                transform=ax.transAxes, fontsize=14)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "09_mitigation_decisions.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


def plot_false_positive_analysis(mitig_stats: dict):
    """Chart 10: Shows HITL approval vs dismissal rates (false positive indicator)."""
    fig, ax = plt.subplots(figsize=(8, 5))
    fig.suptitle("False Positive Analysis (HITL Outcomes)", fontsize=16, fontweight="bold", color="#00ff88")

    dismissed = mitig_stats.get("hitl_dismissed", 0)
    approved = mitig_stats.get("hitl_approved", 0)
    total = dismissed + approved

    if total > 0:
        labels = ["Approved\n(True Positive)", "Dismissed\n(False Positive)"]
        values = [approved, dismissed]
        colors = ["#00FF88", "#FF4444"]
        bars = ax.bar(labels, values, color=colors, edgecolor="#333366", width=0.5)
        ax.set_ylabel("Count")
        for bar, val in zip(bars, values):
            pct = val / total * 100 if total > 0 else 0
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.2,
                    f"{val} ({pct:.0f}%)", ha="center", va="bottom",
                    fontsize=11, color="#00ff88", fontweight="bold")

        fp_rate = dismissed / total * 100 if total > 0 else 0
        ax.text(0.98, 0.95, f"FP Rate: {fp_rate:.1f}%",
                transform=ax.transAxes, ha="right", va="top",
                fontsize=12, color="#ff4444", fontweight="bold",
                bbox=dict(boxstyle="round", facecolor="#111130", edgecolor="#ff4444"))
    else:
        ax.text(0.5, 0.5, "No HITL decisions recorded yet", ha="center", va="center",
                transform=ax.transAxes, fontsize=14)

    plt.tight_layout()
    path = os.path.join(OUTPUT_DIR, "10_false_positive_analysis.png")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {path}")


# =====================================================================
#  Summary report
# =====================================================================

def print_report(event_stats, alert_stats, mitig_stats):
    print(f"\n{'='*65}")
    print("  ANALYTICS REPORT — AUTONOMOUS CYBER-DEFENSE SYSTEM")
    print(f"{'='*65}")

    print(f"\n  --- Event Ingestion ---")
    print(f"  Total events ingested  : {event_stats['total']}")
    print(f"  Duration               : {event_stats['duration_seconds']:.1f}s")
    print(f"  Throughput             : {event_stats['throughput_eps']:.1f} events/sec")
    print(f"  Event label breakdown  :")
    for label, count in sorted(event_stats["labels"].items(), key=lambda x: -x[1]):
        pct = count / event_stats["total"] * 100 if event_stats["total"] > 0 else 0
        print(f"    {label:25s}: {count:5d} ({pct:.1f}%)")

    print(f"\n  --- Detection ---")
    print(f"  Total alerts generated : {alert_stats['total']}")
    print(f"  Attack types detected  :")
    for atype, count in sorted(alert_stats["attack_types"].items(), key=lambda x: -x[1]):
        print(f"    {atype:25s}: {count:5d}")
    print(f"  Severity breakdown     :")
    for sev, count in sorted(alert_stats["severities"].items(), key=lambda x: -x[1]):
        print(f"    {sev:25s}: {count:5d}")

    # NEW: Detection modes
    print(f"\n  --- Detection Modes ---")
    for mode, count in sorted(alert_stats["detection_modes"].items(), key=lambda x: -x[1]):
        print(f"    {mode:25s}: {count:5d}")

    # NEW: Confidence scoring
    scores = alert_stats.get("confidence_scores", [])
    if scores:
        print(f"\n  --- Confidence Scoring ---")
        print(f"  Avg confidence score   : {np.mean(scores):.1f}%")
        print(f"  Median                 : {np.median(scores):.1f}%")
        print(f"  Min / Max              : {min(scores):.1f}% / {max(scores):.1f}%")

    # NEW: Mitigation decisions
    decisions = alert_stats.get("mitigation_decisions", {})
    if decisions:
        print(f"\n  --- Mitigation Decisions ---")
        for dec, count in sorted(decisions.items(), key=lambda x: -x[1]):
            print(f"    {dec:25s}: {count:5d}")

    print(f"\n  --- Mitigation ---")
    print(f"  Total mitigations      : {mitig_stats['total_mitigations']}")
    print(f"  IPs blocked            : {mitig_stats['ips_blocked']}")
    print(f"  IPs rate-limited       : {mitig_stats['ips_rate_limited']}")
    print(f"  HITL dismissed (FP)    : {mitig_stats['hitl_dismissed']}")
    print(f"  HITL approved (TP)     : {mitig_stats['hitl_approved']}")
    if mitig_stats["blocked_ips"]:
        print(f"  Blocked IPs            : {', '.join(mitig_stats['blocked_ips'])}")

    # Detection rate
    normal_count = event_stats["labels"].get("normal", 0)
    attack_count = event_stats["total"] - normal_count
    if attack_count > 0:
        detection_rate = alert_stats["total"] / attack_count * 100
        print(f"\n  --- Effectiveness ---")
        print(f"  Attack events          : {attack_count}")
        print(f"  Alerts raised          : {alert_stats['total']}")
        print(f"  Detection/alert ratio  : {detection_rate:.1f}%")

    print(f"\n  --- Top Attacked IPs ---")
    for ip, count in list(alert_stats["top_ips"].items())[:5]:
        print(f"    {ip:18s}: {count:5d} alerts")

    print(f"\n{'='*65}")
    print(f"  Charts saved to: {OUTPUT_DIR}/")
    print(f"{'='*65}\n")


# =====================================================================
#  Main
# =====================================================================

def main():
    print("=" * 65)
    print("  CYBER-DEFENSE ANALYTICS ENGINE (Enhanced)")
    print("=" * 65)

    print("\n[1/4] Collecting data from Kafka and local files...")
    events = consume_topic("security_events", timeout_ms=10000)
    print(f"  Events from Kafka       : {len(events)}")
    alerts = consume_topic("alerts", timeout_ms=8000)
    print(f"  Alerts from Kafka       : {len(alerts)}")
    supervised_predictions = consume_topic("supervised_predictions", timeout_ms=8000)
    print(f"  Supervised predictions   : {len(supervised_predictions)}")
    audit_log = load_jsonl(os.path.join(DATA_DIR, "audit_log.jsonl"))
    print(f"  Audit log entries       : {len(audit_log)}")
    blocklist = load_json(os.path.join(DATA_DIR, "blocklist.json"))
    print(f"  Blocked IPs             : {len(blocklist)}")
    rate_limits = load_json(os.path.join(DATA_DIR, "rate_limits.json"))
    print(f"  Rate-limited IPs        : {len(rate_limits)}")

    if not events and not alerts:
        print("\n  [ERROR] No data found. Run the system first:")
        print("    ./run.sh start")
        print("    .venv/bin/python producers/synthetic_event_generator.py --eps 20 --duration 30")
        print("    # wait ~60s, then run this script again")
        sys.exit(1)

    print("\n[2/4] Analyzing data...")
    event_stats = analyze_events(events)
    alert_stats = analyze_alerts(alerts)
    if supervised_predictions:
        supervised_modes = Counter()
        for record in supervised_predictions:
            mode = record.get("detection_mode", "supervised_model")
            if mode == "ml_anomaly":
                mode = "supervised_model"
            supervised_modes[mode] += 1
        for mode, count in supervised_modes.items():
            alert_stats["detection_modes"][mode] = alert_stats["detection_modes"].get(mode, 0) + count
    mitig_stats = analyze_mitigations(audit_log, blocklist, rate_limits)

    print("\n[3/4] Generating visualizations...")
    plot_attack_distribution(event_stats, alert_stats)
    plot_severity_distribution(alert_stats)
    plot_top_ips(alert_stats)
    plot_alert_timeline(alert_stats)
    plot_mitigation_summary(mitig_stats)
    plot_pipeline_throughput(event_stats, alert_stats)
    # NEW charts
    plot_confidence_distribution(alert_stats)
    plot_detection_mode_comparison(alert_stats)
    plot_mitigation_decisions(alert_stats)
    plot_false_positive_analysis(mitig_stats)

    print("\n[4/4] Generating report...")
    print_report(event_stats, alert_stats, mitig_stats)


if __name__ == "__main__":
    main()
