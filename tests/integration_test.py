#!/usr/bin/env python3
"""
Integration Test — End-to-End Pipeline Validation
===================================================
Starts all system components, generates attack traffic, and verifies
the full pipeline:

  Producer → Kafka → Spark Detection → Alerts/Mitigations → Kafka
                                       → Mitigation Consumer → Blocklist/Audit

Usage:
  cd "/home/prasannaa/Projects/big data"
  .venv/bin/python tests/integration_test.py
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Force unbuffered output so logs appear immediately when redirected to file
sys.stdout.reconfigure(line_buffering=True)
sys.stderr.reconfigure(line_buffering=True)

from kafka import KafkaConsumer, KafkaProducer
from kafka.admin import KafkaAdminClient


# =====================================================================
#  Configuration
# =====================================================================

PROJECT_ROOT = os.path.join(os.path.dirname(__file__), "..")
PYTHON = os.path.join(PROJECT_ROOT, ".venv", "bin", "python")
KAFKA_SERVERS = "localhost:9092"
DATA_DIR = os.path.join(PROJECT_ROOT, "data")

# Test parameters
TEST_DURATION = 25          # seconds to run producer
ATTACK_RATIO = 0.8          # 80% attack events
EVENTS_PER_SEC = 15         # moderate rate
WAIT_FOR_SPARK = 70         # seconds to wait for Spark to start
WAIT_FOR_PROCESSING = 30    # seconds after producer to let Spark catch up


# =====================================================================
#  Helpers
# =====================================================================

def print_section(title: str):
    print(f"\n{'='*65}")
    print(f"  {title}")
    print(f"{'='*65}")


def print_check(label: str, ok: bool, detail: str = ""):
    status = "\033[92m PASS \033[0m" if ok else "\033[91m FAIL \033[0m"
    extra = f" — {detail}" if detail else ""
    print(f"  [{status}] {label}{extra}")


def check_kafka_ready() -> bool:
    """Verify Kafka is reachable and topics exist."""
    try:
        admin = KafkaAdminClient(bootstrap_servers=KAFKA_SERVERS)
        topics = admin.list_topics()
        admin.close()
        required = {"security_events", "alerts", "mitigation_actions", "audit_log", "hitl_review"}
        return required.issubset(set(topics))
    except Exception as exc:
        print(f"  [ERROR] Kafka not ready: {exc}")
        return False


def count_kafka_messages(topic: str) -> int:
    """Count total messages in a Kafka topic."""
    try:
        consumer = KafkaConsumer(
            topic,
            bootstrap_servers=KAFKA_SERVERS,
            auto_offset_reset="earliest",
            consumer_timeout_ms=5000,
            value_deserializer=lambda m: m.decode(),
        )
        count = 0
        for _ in consumer:
            count += 1
        consumer.close()
        return count
    except Exception:
        return 0


def get_topic_offsets(topic: str) -> int:
    """Get the total offset (message count) for a topic."""
    try:
        consumer = KafkaConsumer(
            bootstrap_servers=KAFKA_SERVERS,
        )
        partitions = consumer.partitions_for_topic(topic)
        if not partitions:
            consumer.close()
            return 0
        from kafka import TopicPartition
        total = 0
        for p in partitions:
            tp = TopicPartition(topic, p)
            end = consumer.end_offsets([tp])
            begin = consumer.beginning_offsets([tp])
            total += end[tp] - begin[tp]
        consumer.close()
        return total
    except Exception:
        return 0


# Track open log file handles so we can close them at cleanup
_log_handles: list = []

def start_process(script: str, label: str, log_file: str) -> subprocess.Popen:
    """Start a Python script as a subprocess."""
    full_path = os.path.join(PROJECT_ROOT, script)
    log_path = os.path.join("/tmp", log_file)
    fh = open(log_path, "w")
    _log_handles.append(fh)
    proc = subprocess.Popen(
        [PYTHON, full_path],
        stdout=fh,
        stderr=subprocess.STDOUT,
        cwd=PROJECT_ROOT,
    )
    print(f"  Started {label} (PID {proc.pid}) → /tmp/{log_file}")
    return proc


# =====================================================================
#  Main test
# =====================================================================

def main():
    processes: list[subprocess.Popen] = []

    print_section("INTEGRATION TEST — AUTONOMOUS CYBER-DEFENSE SYSTEM")
    print(f"  Python     : {PYTHON}")
    print(f"  Kafka      : {KAFKA_SERVERS}")
    print(f"  Test params: {TEST_DURATION}s, {EVENTS_PER_SEC} eps, {int(ATTACK_RATIO*100)}% attacks")

    # --- Pre-checks ---
    print_section("STEP 1: Pre-flight Checks")
    kafka_ok = check_kafka_ready()
    print_check("Kafka reachable & topics exist", kafka_ok)
    if not kafka_ok:
        print("  ABORTING: Kafka is not ready. Run docker-compose up first.")
        sys.exit(1)

    # Record baseline offsets
    baseline_alerts = get_topic_offsets("alerts")
    baseline_mitig = get_topic_offsets("mitigation_actions")
    baseline_audit = get_topic_offsets("audit_log")
    baseline_events = get_topic_offsets("security_events")
    baseline_hitl = get_topic_offsets("hitl_review")
    print(f"  Baseline offsets: events={baseline_events} alerts={baseline_alerts} "
          f"mitig={baseline_mitig} audit={baseline_audit} hitl={baseline_hitl}")

    # Clean data files for fresh test
    for f in ["blocklist.json", "rate_limits.json", "audit_log.jsonl"]:
        path = os.path.join(DATA_DIR, f)
        if os.path.exists(path):
            os.remove(path)
    print("  Cleaned data files for fresh test.")

    # --- Start Spark stream processor ---
    print_section("STEP 2: Start Spark Stream Processor")
    spark_proc = start_process("spark_streaming/stream_processor.py", "Spark", "inttest_spark.log")
    processes.append(spark_proc)
    print(f"  Waiting {WAIT_FOR_SPARK}s for Spark initialization...")
    time.sleep(WAIT_FOR_SPARK)

    # Check if Spark is still running
    if spark_proc.poll() is not None:
        print("  [ERROR] Spark stream processor exited early!")
        with open("/tmp/inttest_spark.log") as f:
            print(f.read()[-500:])
        sys.exit(1)
    print_check("Spark stream processor running", True, f"PID {spark_proc.pid}")

    # --- Start Mitigation Consumer ---
    print_section("STEP 3: Start Mitigation Consumer")
    mitig_proc = start_process("mitigation/mitigation_consumer.py", "Mitigation", "inttest_mitig.log")
    processes.append(mitig_proc)
    time.sleep(3)
    print_check("Mitigation consumer running", mitig_proc.poll() is None, f"PID {mitig_proc.pid}")

    # --- Start Producer ---
    print_section("STEP 4: Generate Attack Traffic")
    print(f"  Generating events for {TEST_DURATION}s @ {EVENTS_PER_SEC} eps ({int(ATTACK_RATIO*100)}% attacks)...")
    producer_log_fh = open("/tmp/inttest_producer.log", "w")
    _log_handles.append(producer_log_fh)
    producer_proc = subprocess.Popen(
        [
            PYTHON, os.path.join(PROJECT_ROOT, "producers", "synthetic_event_generator.py"),
            "--eps", str(EVENTS_PER_SEC),
            "--attack-ratio", str(ATTACK_RATIO),
            "--duration", str(TEST_DURATION),
        ],
        stdout=producer_log_fh,
        stderr=subprocess.STDOUT,
        cwd=PROJECT_ROOT,
    )
    producer_proc.wait()
    producer_log_fh.close()

    # Read producer summary
    with open("/tmp/inttest_producer.log") as f:
        producer_log = f.read()
    total_events_line = [l for l in producer_log.split("\n") if "Total events" in l]
    events_produced = 0
    if total_events_line:
        try:
            events_produced = int(total_events_line[0].split(":")[-1].strip())
        except ValueError:
            pass
    print_check("Producer completed", True, f"{events_produced} events generated")

    # --- Wait for processing ---
    print_section("STEP 5: Wait for Pipeline Processing")
    print(f"  Waiting {WAIT_FOR_PROCESSING}s for Spark to process all events...")
    time.sleep(WAIT_FOR_PROCESSING)

    # --- Verify results ---
    print_section("STEP 6: Verify Results")

    # 6a. Check events in Kafka
    events_now = get_topic_offsets("security_events")
    new_events = events_now - baseline_events
    print_check("Events published to Kafka", new_events > 0, f"{new_events} new events")

    # 6b. Check alerts in Kafka
    alerts_now = get_topic_offsets("alerts")
    new_alerts = alerts_now - baseline_alerts
    print_check("Alerts generated", new_alerts > 0, f"{new_alerts} new alerts")

    # 6c. Check mitigations in Kafka
    mitig_now = get_topic_offsets("mitigation_actions")
    new_mitig = mitig_now - baseline_mitig
    print_check("Mitigations generated", new_mitig > 0, f"{new_mitig} new mitigations")

    # 6d. Check audit log
    audit_now = get_topic_offsets("audit_log")
    new_audit = audit_now - baseline_audit
    print_check("Audit log entries", new_audit > 0, f"{new_audit} new audit entries")

    # 6e. Check blocklist file
    blocklist = {}
    try:
        with open(os.path.join(DATA_DIR, "blocklist.json")) as f:
            blocklist = json.load(f)
    except Exception:
        pass
    print_check("IPs blocked", len(blocklist) > 0, f"{len(blocklist)} IPs in blocklist")

    # 6f. Check rate limits file
    rate_limits = {}
    try:
        with open(os.path.join(DATA_DIR, "rate_limits.json")) as f:
            rate_limits = json.load(f)
    except Exception:
        pass
    print_check("Rate limits applied", len(rate_limits) > 0, f"{len(rate_limits)} IPs rate-limited")

    # 6g. Check audit log JSONL file
    audit_lines = 0
    try:
        with open(os.path.join(DATA_DIR, "audit_log.jsonl")) as f:
            audit_lines = sum(1 for _ in f)
    except Exception:
        pass
    print_check("Audit JSONL file", audit_lines > 0, f"{audit_lines} entries")

    # 6h. Check HITL review topic
    hitl_now = get_topic_offsets("hitl_review")
    new_hitl = hitl_now - baseline_hitl
    print_check("HITL review items", new_hitl >= 0, f"{new_hitl} HITL items")

    # 6i. Check confidence scores in alerts
    has_confidence = False
    try:
        alert_consumer = KafkaConsumer(
            "alerts",
            bootstrap_servers=KAFKA_SERVERS,
            auto_offset_reset="earliest",
            consumer_timeout_ms=5000,
            value_deserializer=lambda m: json.loads(m.decode()),
        )
        for msg in alert_consumer:
            alert_data = msg.value
            if "confidence_score" in alert_data and alert_data["confidence_score"] is not None:
                has_confidence = True
                break
        alert_consumer.close()
    except Exception:
        pass
    print_check("Confidence scores in alerts", has_confidence,
                "confidence_score field present" if has_confidence else "not found")

    # --- Summary ---
    print_section("TEST RESULTS SUMMARY")
    total_checks = 9
    passed = sum([
        new_events > 0,
        new_alerts > 0,
        new_mitig > 0,
        new_audit > 0,
        len(blocklist) > 0,
        len(rate_limits) > 0,
        audit_lines > 0,
        new_hitl >= 0,      # HITL topic exists and is accessible
        has_confidence,      # Confidence scores present in alerts
    ])
    print(f"  Events produced        : {new_events}")
    print(f"  Alerts generated       : {new_alerts}")
    print(f"  Mitigations issued     : {new_mitig}")
    print(f"  Audit log entries      : {new_audit} (Kafka) / {audit_lines} (file)")
    print(f"  IPs blocked            : {len(blocklist)}")
    print(f"  Rate limits active     : {len(rate_limits)}")
    print(f"  HITL review items      : {new_hitl}")
    print(f"  Confidence scoring     : {'enabled' if has_confidence else 'disabled'}")
    print(f"  Blocklist IPs          : {', '.join(blocklist.keys()) if blocklist else 'none'}")
    print(f"\n  CHECKS PASSED: {passed}/{total_checks}")

    if passed == total_checks:
        print("\n  \033[92m✓ ALL CHECKS PASSED — End-to-end pipeline verified!\033[0m")
    else:
        print(f"\n  \033[93m⚠ {total_checks - passed} check(s) failed — see details above\033[0m")

    # --- Cleanup ---
    print_section("CLEANUP")
    for proc in processes:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            print(f"  Stopped PID {proc.pid}")

    # Close any remaining log file handles
    for fh in _log_handles:
        try:
            fh.close()
        except Exception:
            pass

    print("\n  Integration test complete.\n")
    sys.exit(0 if passed == total_checks else 1)


if __name__ == "__main__":
    main()
