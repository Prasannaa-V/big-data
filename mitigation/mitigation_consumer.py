"""
Mitigation Consumer
===================
Kafka consumer that reads from the 'mitigation_actions' topic,
applies playbooks, and executes responses via the enforcement engine.

Also reads from the 'alerts' topic to maintain awareness of all
detections (for audit/logging purposes).

Usage:
  cd "/home/prasannaa/Projects/big data"
  .venv/bin/python mitigation/mitigation_consumer.py
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kafka import KafkaConsumer
from kafka.structs import OffsetAndMetadata

from mitigation.playbooks import build_response
from mitigation.enforcement import EnforcementEngine


# =====================================================================
#  Configuration
# =====================================================================

from config.settings import KAFKA_BOOTSTRAP_SERVERS, HITL_CONFIG

KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", KAFKA_BOOTSTRAP_SERVERS)
MITIGATION_TOPIC = "mitigation_actions"
ALERTS_TOPIC = "alerts"
CONSUMER_GROUP = "mitigation-service"

# Deduplication window: skip duplicate mitigations for same IP+attack
# within this many seconds
DEDUP_WINDOW_SECONDS = 60


# =====================================================================
#  Main consumer loop
# =====================================================================

class MitigationService:
    """Consumes mitigation commands from Kafka and executes them."""

    def __init__(self):
        self.engine = EnforcementEngine(kafka_servers=KAFKA_SERVERS)
        self._running = True
        self._dedup_cache: dict[str, float] = {}  # key → last_executed_ts
        self._hitl_pending: dict[str, dict] = {}   # key → pending HITL items
        self._hitl_lock = threading.Lock()
        self._stats = {
            "messages_received": 0,
            "mitigations_executed": 0,
            "duplicates_skipped": 0,
            "hitl_auto_escalated": 0,
            "hitl_items_received": 0,
            "errors": 0,
        }

        # Graceful shutdown
        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

    def _shutdown(self, signum, frame):
        print(f"\n[MITIGATE] Received signal {signum}, shutting down...")
        self._running = False

    def _is_duplicate(self, src_ip: str, attack_type: str) -> bool:
        """Check if we already mitigated this IP+attack recently."""
        key = f"{src_ip}:{attack_type}"
        now = time.time()
        last = self._dedup_cache.get(key, 0)
        if now - last < DEDUP_WINDOW_SECONDS:
            return True
        self._dedup_cache[key] = now
        return False

    def _cleanup_dedup_cache(self):
        """Remove stale entries from the dedup cache."""
        now = time.time()
        stale = [k for k, v in self._dedup_cache.items() if now - v > DEDUP_WINDOW_SECONDS * 2]
        for k in stale:
            del self._dedup_cache[k]

    def run(self):
        """Main event loop — consume from Kafka, apply playbooks, enforce."""
        print("=" * 65)
        print("  MITIGATION SERVICE")
        print("=" * 65)
        print(f"  Kafka servers  : {KAFKA_SERVERS}")
        print(f"  Topics         : {MITIGATION_TOPIC}")
        print(f"  Consumer group : {CONSUMER_GROUP}")
        print(f"  Dedup window   : {DEDUP_WINDOW_SECONDS}s")
        print(f"  Enforcement    : {self.engine.enforcement_mode}")
        print("=" * 65)

        consumer = KafkaConsumer(
            MITIGATION_TOPIC,
            bootstrap_servers=KAFKA_SERVERS,
            group_id=CONSUMER_GROUP,
            auto_offset_reset="latest",
            enable_auto_commit=False,
            value_deserializer=lambda m: json.loads(m.decode()),
            consumer_timeout_ms=1000,  # poll returns after 1s if no data
        )

        print(f"[MITIGATE] Listening on '{MITIGATION_TOPIC}' topic...")
        print("[MITIGATE] Waiting for mitigation commands... (Ctrl+C to stop)\n")

        # Start HITL monitoring background thread
        self._start_hitl_monitor()

        cleanup_counter = 0

        while self._running:
            try:
                messages = consumer.poll(timeout_ms=1000)
                for tp, records in messages.items():
                    self._process_records(consumer, tp, records)

                # Periodic maintenance
                cleanup_counter += 1
                if cleanup_counter >= 30:  # every ~30s
                    self._cleanup_dedup_cache()
                    removed = self.engine.cleanup_expired()
                    if removed:
                        print(f"[MITIGATE] Cleaned {removed} expired blocklist entries")
                    cleanup_counter = 0

            except Exception as exc:
                self._stats["errors"] += 1
                print(f"[MITIGATE] ERROR: {exc}")
                time.sleep(1)

        # Shutdown
        consumer.close()
        self.engine.flush()
        self._print_summary()
        print("[MITIGATE] Stopped.")

    def _start_hitl_monitor(self):
        """Start a background thread to monitor HITL review items."""
        if not HITL_CONFIG.get("enabled", True):
            return

        import threading

        def _hitl_monitor_loop():
            """Background thread: consume from hitl_review topic for auto-escalation."""
            try:
                hitl_consumer = KafkaConsumer(
                    "hitl_review",
                    bootstrap_servers=KAFKA_SERVERS,
                    group_id="hitl-monitor",
                    auto_offset_reset="latest",
                    enable_auto_commit=True,
                    value_deserializer=lambda m: json.loads(m.decode()),
                    consumer_timeout_ms=1000,
                )
            except Exception as exc:
                print(f"[HITL] Could not start HITL monitor: {exc}")
                return

            timeout_minutes = HITL_CONFIG.get("review_timeout_minutes", 15)
            auto_escalate = HITL_CONFIG.get("auto_escalate_on_timeout", True)

            print(f"[HITL] Monitor started (timeout={timeout_minutes}min, auto_escalate={auto_escalate})")

            while self._running:
                try:
                    messages = hitl_consumer.poll(timeout_ms=2000)
                    now = time.time()

                    # Ingest new HITL items
                    for tp, records in messages.items():
                        for record in records:
                            msg = record.value
                            src_ip = msg.get("src_ip", "unknown")
                            attack_type = msg.get("attack_type", "unknown")
                            key = f"{src_ip}:{attack_type}"
                            with self._hitl_lock:
                                if key not in self._hitl_pending:
                                    self._hitl_pending[key] = {
                                        "message": msg,
                                        "received_at": now,
                                    }
                                    self._stats["hitl_items_received"] += 1
                                    print(f"[HITL] Pending review: {attack_type} from {src_ip} "
                                          f"(confidence={msg.get('confidence_score', '?')})")

                    # Check for timeouts and auto-escalate
                    if auto_escalate:
                        timeout_secs = timeout_minutes * 60
                        with self._hitl_lock:
                            expired = [
                                k for k, v in self._hitl_pending.items()
                                if now - v["received_at"] > timeout_secs
                            ]
                            for key in expired:
                                item = self._hitl_pending.pop(key)
                                msg = item["message"]
                                print(f"[HITL] AUTO-ESCALATED: {msg.get('attack_type')} from "
                                      f"{msg.get('src_ip')} (timed out after {timeout_minutes}min)")
                                self._process_mitigation(msg)
                                self._stats["hitl_auto_escalated"] += 1

                except Exception as exc:
                    print(f"[HITL] Monitor error: {exc}")
                    time.sleep(2)

            hitl_consumer.close()
            print("[HITL] Monitor stopped.")

        monitor_thread = threading.Thread(target=_hitl_monitor_loop, daemon=True)
        monitor_thread.start()

    def _process_records(self, consumer: KafkaConsumer, topic_partition, records) -> bool:
        """Process a batch of records from one Kafka partition and commit on success."""
        for record in records:
            handled = self._process_mitigation(record.value)
            if not handled:
                return False
            consumer.commit({topic_partition: OffsetAndMetadata(record.offset + 1, None, None)})

        return True

    def _process_mitigation(self, msg: dict) -> bool:
        """Process a single mitigation command message."""
        self._stats["messages_received"] += 1

        src_ip = msg.get("src_ip", "unknown")
        attack_type = msg.get("attack_type", "unknown")
        severity = msg.get("severity", "UNKNOWN")
        description = msg.get("description", "")

        # Deduplication
        if self._is_duplicate(src_ip, attack_type):
            self._stats["duplicates_skipped"] += 1
            return True

        print(f"\n[MITIGATE] {'='*50}")
        print(f"  Attack  : {attack_type} ({severity})")
        print(f"  Source  : {src_ip}")
        print(f"  Detail  : {description}")

        # Build response from playbook
        response = build_response(
            src_ip=src_ip,
            attack_type=attack_type,
            severity=severity,
            description=description,
        )

        # Execute via enforcement engine
        try:
            result = self.engine.execute(response)
            self._stats["mitigations_executed"] += 1
        except Exception as exc:
            self._stats["errors"] += 1
            print(f"[MITIGATE] ERROR: {exc}")
            return False

        print(f"  Status  : {result['status']}")
        print(f"  Actions : {len(result['actions'])} executed")
        return True

    def _print_summary(self):
        """Print final summary statistics."""
        print(f"\n{'='*65}")
        print("  MITIGATION SERVICE SUMMARY")
        print(f"{'='*65}")
        print(f"  Messages received    : {self._stats['messages_received']}")
        print(f"  Mitigations executed : {self._stats['mitigations_executed']}")
        print(f"  Duplicates skipped   : {self._stats['duplicates_skipped']}")
        print(f"  HITL items received  : {self._stats['hitl_items_received']}")
        print(f"  HITL auto-escalated  : {self._stats['hitl_auto_escalated']}")
        print(f"  Errors               : {self._stats['errors']}")
        print(f"  IPs currently blocked: {len(self.engine.blocklist)}")
        print(f"  Rate limits active   : {len(self.engine.rate_limits)}")
        print(f"  Engine stats         : {self.engine.stats}")
        print(f"{'='*65}")


# =====================================================================
#  Entry point
# =====================================================================

if __name__ == "__main__":
    service = MitigationService()
    service.run()
