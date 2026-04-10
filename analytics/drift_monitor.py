#!/usr/bin/env python3
"""
Streaming Drift Monitor (baseline vs current)
=============================================

Provides a lightweight model-drift workflow over event distributions.

Modes:
  1) build-baseline: build baseline histogram stats from security_events
  2) check-drift: compare current window to baseline using PSI

Usage:
  .venv/bin/python analytics/drift_monitor.py build-baseline
  .venv/bin/python analytics/drift_monitor.py check-drift
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone

from kafka import KafkaConsumer

# Allow direct execution via `python analytics/drift_monitor.py` from the repo root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analytics.model_registry import log_event


KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
BASELINE_FILE = os.path.join(os.path.dirname(__file__), "output", "drift_baseline.json")
DRIFT_REPORT_FILE = os.path.join(os.path.dirname(__file__), "output", "drift_report.json")
os.makedirs(os.path.dirname(BASELINE_FILE), exist_ok=True)


def consume_events(timeout_ms: int) -> list[dict]:
    messages = []
    group_id = f"drift-monitor-{int(time.time())}"
    consumer = KafkaConsumer(
        "security_events",
        bootstrap_servers=KAFKA_SERVERS,
        auto_offset_reset="earliest",
        group_id=group_id,
        value_deserializer=lambda m: json.loads(m.decode()),
    )

    deadline = time.time() + timeout_ms / 1000
    while time.time() < deadline:
        records = consumer.poll(timeout_ms=1000, max_records=2000)
        if not records:
            continue
        for _tp, msgs in records.items():
            for msg in msgs:
                messages.append(msg.value)

    consumer.close()
    return messages


def distribution(events: list[dict], key: str) -> dict[str, float]:
    counts = Counter(str(e.get(key, "unknown")) for e in events)
    total = sum(counts.values())
    if total == 0:
        return {}
    return {k: v / total for k, v in counts.items()}


def psi(expected: dict[str, float], actual: dict[str, float], epsilon: float = 1e-6) -> float:
    bins = set(expected.keys()) | set(actual.keys())
    value = 0.0
    for b in bins:
        e = max(expected.get(b, 0.0), epsilon)
        a = max(actual.get(b, 0.0), epsilon)
        value += (a - e) * math.log(a / e)
    return value


def build_baseline(timeout_ms: int) -> None:
    events = consume_events(timeout_ms)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sample_size": len(events),
        "event_type_dist": distribution(events, "event_type"),
        "status_code_dist": distribution(events, "status_code"),
        "label_dist": distribution(events, "label"),
    }
    with open(BASELINE_FILE, "w") as f:
        json.dump(payload, f, indent=2)
    print(f"Baseline written: {BASELINE_FILE} (sample_size={len(events)})")


def check_drift(timeout_ms: int, threshold: float) -> None:
    if not os.path.exists(BASELINE_FILE):
        raise FileNotFoundError(f"Baseline file missing: {BASELINE_FILE}")

    with open(BASELINE_FILE) as f:
        baseline = json.load(f)

    current_events = consume_events(timeout_ms)
    current = {
        "event_type_dist": distribution(current_events, "event_type"),
        "status_code_dist": distribution(current_events, "status_code"),
        "label_dist": distribution(current_events, "label"),
    }

    event_type_psi = psi(baseline.get("event_type_dist", {}), current["event_type_dist"])
    status_code_psi = psi(baseline.get("status_code_dist", {}), current["status_code_dist"])
    label_psi = psi(baseline.get("label_dist", {}), current["label_dist"])
    max_psi = max(event_type_psi, status_code_psi, label_psi)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_file": BASELINE_FILE,
        "current_sample_size": len(current_events),
        "threshold": threshold,
        "psi": {
            "event_type": event_type_psi,
            "status_code": status_code_psi,
            "label": label_psi,
            "max": max_psi,
        },
        "drift_detected": max_psi >= threshold,
    }

    with open(DRIFT_REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)

    log_event("drift_check", report)

    print(f"Drift report written: {DRIFT_REPORT_FILE}")
    print(f"Max PSI: {max_psi:.4f} | Threshold: {threshold:.4f} | Drift: {report['drift_detected']}")


def maybe_retrain_if_requested(drift_detected: bool, dataset_path: str | None, label_col: str) -> None:
    """Trigger a supervised benchmark run when drift is detected and a dataset is available."""
    if not drift_detected or not dataset_path:
        return

    benchmark_script = os.path.join(os.path.dirname(__file__), "ml_benchmark.py")
    command = [
        sys.executable,
        benchmark_script,
        "--dataset",
        dataset_path,
        "--label-col",
        label_col,
    ]
    subprocess.run(command, check=True)


def main():
    parser = argparse.ArgumentParser(description="Lightweight drift monitoring for streaming security events")
    parser.add_argument("mode", choices=["build-baseline", "check-drift"], help="Operation mode")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="Kafka consume duration in milliseconds")
    parser.add_argument("--threshold", type=float, default=0.2, help="PSI threshold for drift")
    parser.add_argument("--retrain-dataset", default="", help="Optional labeled dataset path used when drift is detected")
    parser.add_argument("--label-col", default="label", help="Label column for retraining (default: label)")
    args = parser.parse_args()

    if args.mode == "build-baseline":
        build_baseline(args.timeout_ms)
    else:
        check_drift(args.timeout_ms, args.threshold)
        if os.path.exists(DRIFT_REPORT_FILE):
            with open(DRIFT_REPORT_FILE) as f:
                report = json.load(f)
            maybe_retrain_if_requested(report.get("drift_detected", False), args.retrain_dataset or None, args.label_col)


if __name__ == "__main__":
    main()
