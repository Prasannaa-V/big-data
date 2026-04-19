"""
Spark Structured Streaming — Main Stream Processor
====================================================
Orchestrates the full detection pipeline:

  1. Reads raw security events from Kafka 'security_events' topic
  2. Parses JSON, enforces schema, adds event timestamp + watermark
  3. Extracts windowed features via feature_extraction module
  4. Runs all detection rules via intrusion_detection module
  5. Publishes alerts → 'alerts' topic
  6. Publishes mitigation commands → 'mitigation_actions' topic
  7. Prints detected intrusions to console for debugging

Usage (local with PySpark):
  cd "/home/prasannaa/Projects/big data"
  .venv/bin/python spark_streaming/stream_processor.py

Usage (spark-submit):
  spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.1 \\
      spark_streaming/stream_processor.py
"""

import os
import sys
import fcntl
import signal
import json
from typing import Iterable

# Allow imports from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from pyspark.sql.types import (
    StructType, StructField, StringType, IntegerType,
)

from spark_streaming.feature_extraction import (
    extract_brute_force_features,
    extract_dos_features,
    extract_port_scan_features,
    extract_web_scan_features,
    extract_privilege_escalation_features,
)
from spark_streaming.intrusion_detection import (
    detect_brute_force,
    detect_brute_force_adaptive,
    detect_dos,
    detect_dos_adaptive,
    detect_port_scan,
    detect_web_scan,
    detect_privilege_escalation,
    format_as_alert,
    format_as_mitigation,
    format_as_mitigation_auto_only,
    format_as_hitl_review,
)
from spark_streaming.anomaly_detection import detect_request_anomalies
from spark_streaming.ml_detector import get_ml_detector
from spark_streaming.supervised_detection import score_batch
from kafka import KafkaProducer


# =====================================================================
#  Configuration
# =====================================================================

from config.settings import (
    KAFKA_BOOTSTRAP_SERVERS,
    SPARK_APP_NAME,
    SPARK_MASTER_MODE,
    SPARK_MASTER_URL,
    ADAPTIVE_DETECTION,
    ANOMALY_DETECTION,
    ML_DETECTION,
    CONFIDENCE_SCORING,
    HITL_CONFIG,
)

# Use localhost when running outside Docker, kafka:29092 inside Docker
KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", KAFKA_BOOTSTRAP_SERVERS)
CHECKPOINT_BASE = os.environ.get(
    "SPARK_CHECKPOINT_DIR",
    os.path.join(os.path.dirname(__file__), "..", "data", "checkpoints"),
)

SPARK_KAFKA_PACKAGE = "org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.8"
CONSOLE_QUERY_VERSION = "v4"
ENABLE_CONSOLE_MONITOR = os.environ.get("ENABLE_CONSOLE_MONITOR", "false").lower() == "true"
STREAM_AWAIT_TIMEOUT_SECONDS = int(os.environ.get("STREAM_AWAIT_TIMEOUT_SECONDS", "5"))
SPARK_LOG_LEVEL = os.environ.get("SPARK_LOG_LEVEL", "ERROR").upper()
CHECKPOINT_FILE_MANAGER_CLASS = os.environ.get(
    "SPARK_CHECKPOINT_FILE_MANAGER_CLASS",
    "org.apache.spark.sql.execution.streaming.checkpointing.FileContextBasedCheckpointFileManager",
)
SUPERVISED_DETECTION_ENABLED = os.environ.get("SUPERVISED_DETECTION_ENABLED", "false").lower() == "true"
PROCESS_LOCK_FILE = os.environ.get(
    "STREAM_PROCESSOR_LOCK_FILE",
    os.path.join(CHECKPOINT_BASE, ".stream_processor.lock"),
)

NOISY_LOGGER_LEVEL = os.environ.get("SPARK_NOISY_LOGGER_LEVEL", "ERROR").upper()
NOISY_LOGGERS = [
    "org.apache.spark.sql.execution.streaming.checkpointing.ChecksumCheckpointFileManager",
    "org.apache.spark.sql.execution.streaming.checkpointing",
    "org.apache.spark.sql.execution.streaming.state.HDFSBackedStateStoreProvider",
    "org.apache.spark.scheduler.DAGScheduler",
    "ChecksumCheckpointFileManager",
    "HDFSBackedStateStoreProvider",
]


# =====================================================================
#  Event schema  (must match what the producer publishes)
# =====================================================================

EVENT_SCHEMA = StructType([
    StructField("event_id",    StringType(),  True),
    StructField("timestamp",   StringType(),  True),
    StructField("event_type",  StringType(),  True),
    StructField("src_ip",      StringType(),  True),
    StructField("dst_port",    IntegerType(), True),
    StructField("username",    StringType(),  True),
    StructField("http_method", StringType(),  True),
    StructField("endpoint",    StringType(),  True),
    StructField("status_code", IntegerType(), True),
    StructField("user_agent",  StringType(),  True),
    StructField("bytes_sent",  IntegerType(), True),
    StructField("protocol",    StringType(),  True),
    StructField("label",       StringType(),  True),
])


# =====================================================================
#  Spark session
# =====================================================================

def create_spark_session() -> SparkSession:
    """Initialise SparkSession with Kafka integration jars."""
    mode = os.environ.get("SPARK_MASTER_MODE", SPARK_MASTER_MODE).lower()
    master_url = os.environ.get("SPARK_MASTER_URL", SPARK_MASTER_URL)

    if mode == "cluster":
        effective_master = master_url
    elif mode == "local":
        effective_master = "local[*]"
    else:
        # auto mode: if the Kafka bootstrap points to the Docker-internal
        # address, we're inside Docker → use the cluster Spark master.
        # Otherwise, fall back to local[*] for development.
        if "kafka:" in KAFKA_SERVERS:
            effective_master = master_url
            print(f"[SPARK] Auto-detected Docker environment → cluster mode ({master_url})")
        else:
            effective_master = "local[*]"
            print("[SPARK] Auto-detected host environment → local[*] mode")

    return (
        SparkSession.builder
        .appName(SPARK_APP_NAME)
        .master(effective_master)
        .config("spark.jars.packages", SPARK_KAFKA_PACKAGE)
        .config("spark.sql.shuffle.partitions", "4")
        .config("spark.streaming.stopGracefullyOnShutdown", "true")
        .config("spark.sql.streaming.schemaInference", "true")
        .config("spark.sql.adaptive.enabled", "false")
        .getOrCreate()
    )


def suppress_noisy_spark_loggers(spark: SparkSession, logger_names: Iterable[str], level: str = "ERROR") -> None:
    """Lower verbosity of specific Spark internals that can flood logs in local runs."""
    logger_names = list(logger_names)
    if not logger_names:
        return

    try:
        jvm = spark.sparkContext._jvm

        try:
            configurator = jvm.org.apache.logging.log4j.core.config.Configurator
            target_level = getattr(jvm.org.apache.logging.log4j.Level, level)
            for logger_name in logger_names:
                configurator.setLevel(logger_name, target_level)
            return
        except Exception:
            pass

        log4j = jvm.org.apache.log4j
        target_level = getattr(log4j.Level, level)
        for logger_name in logger_names:
            log4j.LogManager.getLogger(logger_name).setLevel(target_level)
    except Exception:
        pass


def stop_streaming_queries(queries) -> None:
    """Best-effort shutdown for all running streaming queries."""
    for q in queries:
        try:
            if q.isActive:
                q.stop()
        except Exception:
            pass


def acquire_single_instance_lock(lock_file_path: str):
    """Acquire an exclusive non-blocking lock so only one processor instance runs."""
    os.makedirs(os.path.dirname(lock_file_path), exist_ok=True)
    lock_file = open(lock_file_path, "w")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock_file.close()
        return None

    lock_file.seek(0)
    lock_file.truncate(0)
    lock_file.write(str(os.getpid()))
    lock_file.flush()
    return lock_file


def compact_exception_message(exc: Exception, max_chars: int = 500) -> str:
    """Return a short single-line exception summary to avoid massive trace spam."""
    text = str(exc).replace("\n", " ").strip()
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + " ..."


# =====================================================================
#  Kafka → parsed DataFrame
# =====================================================================

def read_security_events(spark: SparkSession):
    """
    Read from Kafka 'security_events' topic and return a streaming
    DataFrame with schema-enforced columns and an event_timestamp
    column (with watermark) suitable for windowed aggregations.
    """
    raw = (
        spark.readStream
        .format("kafka")
        .option("kafka.bootstrap.servers", KAFKA_SERVERS)
        .option("subscribe", "security_events")
        .option("startingOffsets", "latest")
        .option("failOnDataLoss", "false")
        .option("maxOffsetsPerTrigger", 10000)
        .load()
    )

    parsed = (
        raw
        .select(
            F.from_json(
                F.col("value").cast("string"),
                EVENT_SCHEMA,
            ).alias("evt")
        )
        .select("evt.*")
        # Derive event_timestamp from the ISO-8601 string
        .withColumn("event_timestamp", F.to_timestamp("timestamp"))
        # Drop rows with null timestamp (corrupt events)
        .filter(F.col("event_timestamp").isNotNull())
        # Watermark: allow up to 30 s of late data
        .withWatermark("event_timestamp", "30 seconds")
    )

    return parsed


# =====================================================================
#  Sink helpers
# =====================================================================

def _checkpoint(name: str) -> str:
    """Return a checkpoint path for a given query name."""
    path = os.path.join(CHECKPOINT_BASE, name)
    os.makedirs(path, exist_ok=True)
    return path


def write_to_kafka(df, topic: str, query_name: str, output_mode: str = "update"):
    """Write a streaming DataFrame (with key/value columns) to Kafka."""
    return (
        df
        .writeStream
        .format("kafka")
        .option("kafka.bootstrap.servers", KAFKA_SERVERS)
        .option("topic", topic)
        .option("checkpointLocation", _checkpoint(query_name))
        .queryName(query_name)
        .outputMode(output_mode)
        .start()
    )


def write_to_console(df, query_name: str, output_mode: str = "update"):
    """Write a streaming DataFrame to the console (for debugging)."""
    return (
        df
        .writeStream
        .format("console")
        .option("truncate", "false")
        .option("numRows", 20)
        .option("checkpointLocation", _checkpoint(query_name))
        .queryName(query_name)
        .outputMode(output_mode)
        .start()
    )


# =====================================================================
#  foreachBatch handlers for adaptive / anomaly detection
#  (avoids Spark 4.x streaming-streaming join NPE bug)
# =====================================================================

def _write_detections_to_kafka(det_df):
    """Write formatted alerts + mitigations from a *batch* DataFrame to Kafka.
    
    Now splits mitigation output:
      - auto_mitigate → mitigation_actions topic
      - hitl_review   → hitl_review topic
      - log_only      → alert only, no mitigation
    """
    if det_df.isEmpty():
        return
    # Always write alerts (all detections)
    format_as_alert(det_df).write.format("kafka") \
        .option("kafka.bootstrap.servers", KAFKA_SERVERS) \
        .option("topic", "alerts").save()
    # Auto-mitigate: only high-confidence detections
    auto_df = format_as_mitigation_auto_only(det_df)
    if not auto_df.isEmpty():
        auto_df.write.format("kafka") \
            .option("kafka.bootstrap.servers", KAFKA_SERVERS) \
            .option("topic", "mitigation_actions").save()
    # HITL review: medium-confidence detections
    if HITL_CONFIG.get("enabled", True):
        hitl_df = format_as_hitl_review(det_df)
        if not hitl_df.isEmpty():
            hitl_df.write.format("kafka") \
                .option("kafka.bootstrap.servers", KAFKA_SERVERS) \
                .option("topic", "hitl_review").save()


def _create_adaptive_bf_handler():
    """foreachBatch handler: adaptive brute-force detection."""
    def _handler(batch_df, batch_id):
        if batch_df.isEmpty():
            return
        baseline = batch_df.groupBy("window").agg(
            F.avg("failed_login_count").alias("bf_mean"),
            F.coalesce(
                F.stddev_pop(F.col("failed_login_count").cast("double")),
                F.lit(0.0),
            ).alias("bf_stddev"),
            F.count("*").alias("bf_sample_size"),
        )
        detections = detect_brute_force_adaptive(batch_df, baseline)
        _write_detections_to_kafka(detections)
    return _handler


def _create_adaptive_dos_handler():
    """foreachBatch handler: adaptive DoS + anomaly z-score detection."""
    anomaly_on = bool(ANOMALY_DETECTION.get("enabled", True))

    def _handler(batch_df, batch_id):
        if batch_df.isEmpty():
            return
        baseline = batch_df.groupBy("window").agg(
            F.avg("request_count").alias("dos_mean"),
            F.coalesce(
                F.stddev_pop(F.col("request_count").cast("double")),
                F.lit(0.0),
            ).alias("dos_stddev"),
            F.count("*").alias("dos_sample_size"),
        )
        # Adaptive DoS
        _write_detections_to_kafka(detect_dos_adaptive(batch_df, baseline))
        # Anomaly z-score
        if anomaly_on:
            _write_detections_to_kafka(detect_request_anomalies(batch_df, baseline))
    return _handler


def _publish_supervised_records(records) -> None:
    """Publish supervised model records to alert and mitigation/HITL topics."""
    if not records:
        return

    producer = KafkaProducer(
        bootstrap_servers=KAFKA_SERVERS,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        key_serializer=lambda k: k.encode("utf-8") if k else None,
    )
    try:
        for record in records:
            key = str(record.get("key", ""))
            try:
                payload = json.loads(record.get("value", "{}"))
            except (json.JSONDecodeError, TypeError):
                continue

            producer.send("supervised_predictions", key=key, value=payload)

            if payload.get("is_attack", False):
                alert_payload = dict(payload)
                alert_payload["record_type"] = "alert"
                producer.send("alerts", key=key, value=alert_payload)

            decision = payload.get("mitigation_decision", "log_only")
            if payload.get("is_attack", False):
                if decision == "auto_mitigate":
                    producer.send("mitigation_actions", key=key, value=payload)
                elif decision == "hitl_review" and HITL_CONFIG.get("enabled", True):
                    producer.send("hitl_review", key=key, value=payload)
        producer.flush()
    finally:
        producer.close()


# =====================================================================
#  Main pipeline
# =====================================================================

def main():
    lock_file = acquire_single_instance_lock(PROCESS_LOCK_FILE)
    if lock_file is None:
        print("[SPARK] Another stream_processor instance is already running.")
        print(f"[SPARK] Stop existing process or remove lock file: {PROCESS_LOCK_FILE}")
        return

    spark = create_spark_session()
    spark.sparkContext.setLogLevel(SPARK_LOG_LEVEL)
    suppress_noisy_spark_loggers(spark, NOISY_LOGGERS, NOISY_LOGGER_LEVEL)

    stop_requested = False

    def _request_stop(signum, _frame):
        nonlocal stop_requested
        stop_requested = True
        signal_name = "SIGINT" if signum == signal.SIGINT else "SIGTERM"
        print(f"\n[SPARK] {signal_name} received; graceful shutdown requested...")

    signal.signal(signal.SIGINT, _request_stop)
    signal.signal(signal.SIGTERM, _request_stop)

    print("=" * 65)
    print("  CYBER-DEFENSE STREAM PROCESSOR")
    print("=" * 65)
    print(f"  Kafka servers     : {KAFKA_SERVERS}")
    print(f"  Checkpoint base   : {CHECKPOINT_BASE}")
    print(f"  Spark master mode : {os.environ.get('SPARK_MASTER_MODE', SPARK_MASTER_MODE)}")
    print(f"  Spark version     : {spark.version}")
    print(f"  Spark log level   : {SPARK_LOG_LEVEL}")
    print(f"  Checkpoint mgr    : {CHECKPOINT_FILE_MANAGER_CLASS}")
    print("=" * 65)

    # ---- 1. Ingest from Kafka ----
    events = read_security_events(spark)
    print("[SPARK] Connected to 'security_events' topic.")

    # ---- 1b. Kappa Architecture: Write to Data Lake (Cold Storage) ----
    lake_path = os.path.abspath(os.path.join(CHECKPOINT_BASE, "..", "data_lake", "raw_events"))
    q_data_lake = (
        events.writeStream
        .format("parquet")
        .option("path", lake_path)
        .option("checkpointLocation", _checkpoint("data_lake"))
        .outputMode("append")
        .queryName("data_lake_sink")
        .start()
    )
    print(f"[SPARK] Cold Storage Data Lake configured at: {lake_path}")

    # ---- 2. Feature extraction ----
    bf_features  = extract_brute_force_features(events)
    dos_features = extract_dos_features(events)
    ps_features  = extract_port_scan_features(events)
    ws_features  = extract_web_scan_features(events)
    pe_features  = extract_privilege_escalation_features(events)
    print("[SPARK] Feature extraction pipelines defined.")

    # ---- 3. Static intrusion detection ----
    bf_detections  = detect_brute_force(bf_features)
    dos_detections = detect_dos(dos_features)
    ps_detections  = detect_port_scan(ps_features)
    ws_detections  = detect_web_scan(ws_features)
    pe_detections  = detect_privilege_escalation(pe_features)
    print("[SPARK] Detection rules applied.")

    # ---- 4. Static detections → Kafka (update mode) ----
    queries = [q_data_lake]

    for prefix, det_df in [
        ("bf",  bf_detections),
        ("dos", dos_detections),
        ("ps",  ps_detections),
        ("ws",  ws_detections),
        ("pe",  pe_detections),
    ]:
        alert_df = format_as_alert(det_df)
        queries.append(write_to_kafka(alert_df, "alerts", f"{prefix}_alerts"))
        # Auto-mitigate only
        mitig_df = format_as_mitigation_auto_only(det_df)
        queries.append(write_to_kafka(mitig_df, "mitigation_actions", f"{prefix}_mitig"))
        # HITL review
        if HITL_CONFIG.get("enabled", True):
            hitl_df = format_as_hitl_review(det_df)
            queries.append(write_to_kafka(hitl_df, "hitl_review", f"{prefix}_hitl"))

    # ---- 5. Adaptive / Anomaly via foreachBatch ----
    # Streaming-streaming joins trigger an NPE in Spark 4.x
    # (StreamingSymmetricHashJoinExec bug).  foreachBatch converts each
    # micro-batch into a regular DataFrame so joins are batch-batch.
    adaptive_enabled = bool(ADAPTIVE_DETECTION.get("enabled", True))
    if adaptive_enabled:
        q_bf_adpt = (
            bf_features.writeStream
            .foreachBatch(_create_adaptive_bf_handler())
            .option("checkpointLocation", _checkpoint("bf_adaptive_batch"))
            .outputMode("update")
            .queryName("bf_adaptive_batch")
            .start()
        )
        queries.append(q_bf_adpt)

        q_dos_adpt = (
            dos_features.writeStream
            .foreachBatch(_create_adaptive_dos_handler())
            .option("checkpointLocation", _checkpoint("dos_adaptive_batch"))
            .outputMode("update")
            .queryName("dos_adaptive_batch")
            .start()
        )
        queries.append(q_dos_adpt)
        print("[SPARK] Adaptive + anomaly detection enabled (foreachBatch).")

    # ---- 5b. ML Isolation Forest via foreachBatch ----
    ml_enabled = bool(ML_DETECTION.get("enabled", True))
    ml_detector = get_ml_detector()
    if ml_enabled and ml_detector.is_available:
        def _ml_dos_handler(batch_df, batch_id):
            if batch_df.isEmpty():
                return
            anomaly_df = ml_detector.process_batch(batch_df, batch_id)
            if anomaly_df is not None and not anomaly_df.isEmpty():
                _write_detections_to_kafka(anomaly_df)

        q_ml = (
            dos_features.writeStream
            .foreachBatch(_ml_dos_handler)
            .option("checkpointLocation", _checkpoint("ml_isolation_forest"))
            .outputMode("update")
            .queryName("ml_isolation_forest")
            .start()
        )
        queries.append(q_ml)
        print("[SPARK] ML Isolation Forest detection enabled (foreachBatch).")
    else:
        print("[SPARK] ML Isolation Forest detection disabled.")

    # ---- 5c. Supervised model scoring via foreachBatch ----
    if SUPERVISED_DETECTION_ENABLED:
        def _supervised_handler(batch_df, batch_id):
            if batch_df.isEmpty():
                return
            records = score_batch(batch_df)
            _publish_supervised_records(records)

        q_supervised = (
            events.writeStream
            .foreachBatch(_supervised_handler)
            .option("checkpointLocation", _checkpoint("supervised_model"))
            .outputMode("append")
            .queryName("supervised_model")
            .start()
        )
        queries.append(q_supervised)
        print("[SPARK] Supervised model detection enabled (foreachBatch).")
    else:
        print("[SPARK] Supervised model detection disabled.")

    # ---- 6. Console output (optional; disabled by default for Spark 4.1.1 stability) ----
    if ENABLE_CONSOLE_MONITOR:
        console_cols = ["window", "src_ip", "attack_type", "severity", "description"]
        console_union = bf_detections.select(*console_cols)
        for det in [dos_detections, ps_detections, ws_detections, pe_detections]:
            console_union = console_union.unionByName(det.select(*console_cols))
        q_console = write_to_console(console_union, f"console_alerts_{CONSOLE_QUERY_VERSION}")
        queries.append(q_console)
        print("[SPARK] Console monitor enabled.")
    else:
        print("[SPARK] Console monitor disabled (set ENABLE_CONSOLE_MONITOR=true to enable).")

    print(f"[SPARK] {len(queries)} streaming queries started.")
    print("[SPARK] Waiting for events... (press Ctrl+C to stop)\n")

    # Re-assert custom signal handlers after query startup to avoid Spark's
    # default SIGINT handler surfacing noisy Py4J reentrant traces.
    signal.signal(signal.SIGINT, _request_stop)
    signal.signal(signal.SIGTERM, _request_stop)

    suppress_noisy_spark_loggers(spark, NOISY_LOGGERS, NOISY_LOGGER_LEVEL)

    # ---- 6. Await termination ----
    try:
        while not stop_requested:
            if spark.streams.awaitAnyTermination(STREAM_AWAIT_TIMEOUT_SECONDS):
                break

            failed = [q for q in queries if q.exception() is not None]
            if failed:
                print("\n[SPARK] One or more streaming queries failed:")
                for q in failed:
                    try:
                        err = q.exception()
                    except Exception as ex:
                        err = ex
                    print(f"  - {q.name}: {compact_exception_message(err)}")
                break
    except KeyboardInterrupt:
        stop_requested = True
        print("\n[SPARK] Keyboard interrupt received; shutting down...")
    except Exception as exc:
        if not stop_requested:
            print(f"\n[SPARK] Stream manager exited with: {compact_exception_message(exc)}")
    finally:
        print("[SPARK] Stopping streaming queries...")
        stop_streaming_queries(queries)
        try:
            spark.stop()
        except Exception:
            pass
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            lock_file.close()
        except Exception:
            pass
        print("[SPARK] Stopped.")


if __name__ == "__main__":
    main()
