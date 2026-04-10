"""
Intrusion Detection Module
===========================
Applies threshold-based detection rules on the windowed feature
DataFrames produced by the feature_extraction module.

Each detector filters rows that exceed the configured thresholds and
tags them with attack_type and severity.

Also provides helper functions to format detection results into
the canonical alert and mitigation JSON schemas for publishing to Kafka.
"""

from pyspark.sql import DataFrame
from pyspark.sql import functions as F

from config.settings import DETECTION_RULES, MITIGATION_ACTIONS, ADAPTIVE_DETECTION
from spark_streaming.confidence_scorer import add_confidence_scores


# =====================================================================
#  Detection thresholds — derived from central config
# =====================================================================

THRESHOLDS = {
    "brute_force": {
        "failed_login_threshold": DETECTION_RULES["brute_force"]["failed_login_threshold"],
        "severity": DETECTION_RULES["brute_force"]["severity"],
    },
    "dos": {
        "request_rate_threshold": DETECTION_RULES["dos_attack"]["request_rate_threshold"],
        "severity": DETECTION_RULES["dos_attack"]["severity"],
    },
    "port_scan": {
        "unique_ports_threshold": DETECTION_RULES["port_scan"]["unique_ports_threshold"],
        "severity": DETECTION_RULES["port_scan"]["severity"],
    },
    "web_scan": {
        "error_404_threshold": DETECTION_RULES["web_scan"]["error_404_threshold"],
        "severity": DETECTION_RULES["web_scan"]["severity"],
    },
    "privilege_escalation": {
        "admin_access_threshold": DETECTION_RULES["privilege_escalation"]["admin_access_threshold"],
        "severity": DETECTION_RULES["privilege_escalation"]["severity"],
    },
}


# =====================================================================
#  Individual detectors
# =====================================================================

def detect_brute_force(features_df: DataFrame) -> DataFrame:
    """
    Rule: >= N failed logins from same IP within the time window.
    Input:  windowed brute-force features (from feature_extraction)
    Output: rows that exceed the threshold, tagged with attack metadata.
    """
    t = THRESHOLDS["brute_force"]
    return (
        features_df
        .filter(F.col("failed_login_count") >= t["failed_login_threshold"])
        .withColumn("attack_type", F.lit("brute_force"))
        .withColumn("severity", F.lit(t["severity"]))
        .withColumn("details", F.col("failed_login_count").cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Brute-force: "),
                F.col("failed_login_count").cast("string"),
                F.lit(" failed logins from "),
                F.col("src_ip"),
            ),
        )
    )


def detect_dos(features_df: DataFrame) -> DataFrame:
    """
    Rule: >= N requests from same IP within a short window.
    """
    t = THRESHOLDS["dos"]
    return (
        features_df
        .filter(F.col("request_count") >= t["request_rate_threshold"])
        .withColumn("attack_type", F.lit("dos"))
        .withColumn("severity", F.lit(t["severity"]))
        .withColumn("details", F.col("request_count").cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("DoS: "),
                F.col("request_count").cast("string"),
                F.lit(" requests from "),
                F.col("src_ip"),
            ),
        )
    )


def detect_port_scan(features_df: DataFrame) -> DataFrame:
    """
    Rule: >= N unique destination ports from same IP.
    """
    t = THRESHOLDS["port_scan"]
    return (
        features_df
        .filter(F.col("unique_ports") >= t["unique_ports_threshold"])
        .withColumn("attack_type", F.lit("port_scan"))
        .withColumn("severity", F.lit(t["severity"]))
        .withColumn("details", F.col("unique_ports").cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Port scan: "),
                F.col("unique_ports").cast("string"),
                F.lit(" unique ports from "),
                F.col("src_ip"),
            ),
        )
    )


def detect_web_scan(features_df: DataFrame) -> DataFrame:
    """
    Rule: >= N HTTP 404 responses from same IP.
    """
    t = THRESHOLDS["web_scan"]
    return (
        features_df
        .filter(F.col("error_404_count") >= t["error_404_threshold"])
        .withColumn("attack_type", F.lit("web_scan"))
        .withColumn("severity", F.lit(t["severity"]))
        .withColumn("details", F.col("error_404_count").cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Web scan: "),
                F.col("error_404_count").cast("string"),
                F.lit(" 404 errors from "),
                F.col("src_ip"),
            ),
        )
    )


def detect_privilege_escalation(features_df: DataFrame) -> DataFrame:
    """
    Rule: >= N accesses to sensitive endpoints from same IP.
    """
    t = THRESHOLDS["privilege_escalation"]
    return (
        features_df
        .filter(F.col("sensitive_access_count") >= t["admin_access_threshold"])
        .withColumn("attack_type", F.lit("privilege_escalation"))
        .withColumn("severity", F.lit(t["severity"]))
        .withColumn("details", F.col("sensitive_access_count").cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Privilege escalation: "),
                F.col("sensitive_access_count").cast("string"),
                F.lit(" sensitive accesses from "),
                F.col("src_ip"),
            ),
        )
    )


# =====================================================================
#  Adaptive detectors (dynamic thresholding)
# =====================================================================

def detect_dos_adaptive(features_df: DataFrame, baseline_df: DataFrame) -> DataFrame:
    """
    Adaptive DoS detector: threshold = max(static_floor, baseline_mean * multiplier)
    with a minimum sample-size guard.
    """
    cfg = ADAPTIVE_DETECTION
    multiplier = float(cfg["baseline_multiplier"])
    min_samples = int(cfg["min_samples_per_window"])
    floor = int(cfg["fallback_static_floor"]["dos"])

    joined = features_df.join(baseline_df, on="window", how="inner")

    return (
        joined
        .withColumn(
            "dynamic_threshold",
            F.greatest(F.lit(float(floor)), F.col("dos_mean") * F.lit(multiplier)),
        )
        .filter(F.col("dos_sample_size") >= F.lit(min_samples))
        .filter(F.col("request_count") >= F.col("dynamic_threshold"))
        .withColumn("attack_type", F.lit("dos"))
        .withColumn("severity", F.lit("HIGH"))
        .withColumn("details", F.round(F.col("request_count"), 2).cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Adaptive DoS: req="),
                F.col("request_count").cast("string"),
                F.lit(" threshold="),
                F.round(F.col("dynamic_threshold"), 2).cast("string"),
                F.lit(" from "),
                F.col("src_ip"),
            ),
        )
        .withColumn("detection_mode", F.lit("adaptive_threshold"))
    )


def detect_brute_force_adaptive(features_df: DataFrame, baseline_df: DataFrame) -> DataFrame:
    """
    Adaptive brute-force detector using window-level baseline failed-login mean.
    """
    cfg = ADAPTIVE_DETECTION
    multiplier = float(cfg["baseline_multiplier"])
    min_samples = int(cfg["min_samples_per_window"])
    floor = int(cfg["fallback_static_floor"]["brute_force"])

    joined = features_df.join(baseline_df, on="window", how="inner")

    return (
        joined
        .withColumn(
            "dynamic_threshold",
            F.greatest(F.lit(float(floor)), F.col("bf_mean") * F.lit(multiplier)),
        )
        .filter(F.col("bf_sample_size") >= F.lit(min_samples))
        .filter(F.col("failed_login_count") >= F.col("dynamic_threshold"))
        .withColumn("attack_type", F.lit("brute_force"))
        .withColumn("severity", F.lit("HIGH"))
        .withColumn("details", F.round(F.col("failed_login_count"), 2).cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Adaptive brute-force: failed="),
                F.col("failed_login_count").cast("string"),
                F.lit(" threshold="),
                F.round(F.col("dynamic_threshold"), 2).cast("string"),
                F.lit(" from "),
                F.col("src_ip"),
            ),
        )
        .withColumn("detection_mode", F.lit("adaptive_threshold"))
    )


# =====================================================================
#  Output formatters
# =====================================================================

def _ensure_detection_columns(df: DataFrame) -> DataFrame:
    """Ensure all standard detection metadata columns exist."""
    if "detection_mode" not in df.columns:
        df = df.withColumn("detection_mode", F.lit("static_threshold"))
    else:
        df = df.withColumn("detection_mode", F.coalesce(F.col("detection_mode"), F.lit("static_threshold")))

    if "dynamic_threshold" not in df.columns:
        df = df.withColumn("dynamic_threshold", F.lit(None).cast("double"))
    else:
        df = df.withColumn("dynamic_threshold", F.col("dynamic_threshold").cast("double"))

    if "anomaly_score" not in df.columns:
        df = df.withColumn("anomaly_score", F.lit(None).cast("double"))
    else:
        df = df.withColumn("anomaly_score", F.col("anomaly_score").cast("double"))

    return df


def format_as_alert(detection_df: DataFrame) -> DataFrame:
    """
    Convert a detection DataFrame into the alert JSON schema for the
    'alerts' Kafka topic.

    Enriches with confidence_score and mitigation_decision.
    Output columns: key (src_ip), value (JSON string)
    """
    df = _ensure_detection_columns(detection_df)

    # Add confidence scoring
    df = add_confidence_scores(df)

    return (
        df
        .withColumn("window_start", F.col("window.start").cast("string"))
        .withColumn("window_end", F.col("window.end").cast("string"))
        .withColumn(
            "alert_json",
            F.to_json(
                F.struct(
                    F.lit("alert").alias("record_type"),
                    F.current_timestamp().cast("string").alias("alert_time"),
                    "src_ip",
                    "attack_type",
                    "severity",
                    "window_start",
                    "window_end",
                    "details",
                    "description",
                    "detection_mode",
                    "dynamic_threshold",
                    "anomaly_score",
                    "confidence_score",
                    "mitigation_decision",
                )
            ),
        )
        .select(
            F.col("src_ip").alias("key"),
            F.col("alert_json").alias("value"),
        )
    )


def format_as_mitigation(detection_df: DataFrame) -> DataFrame:
    """
    Convert a detection DataFrame into mitigation command JSON for the
    'mitigation_actions' Kafka topic.

    Now gated by confidence scoring:
      - auto_mitigate  → mitigation_actions topic
      - hitl_review    → hitl_review topic (handled separately)
      - log_only       → filtered out (alert-only)

    Maps severity → action automatically.
    """
    df = _ensure_detection_columns(detection_df)

    # Add confidence scoring
    df = add_confidence_scores(df)

    return (
        df
        .withColumn(
            "action",
            F.when(F.col("severity") == "CRITICAL", F.lit("block_ip_and_rate_limit"))
            .when(F.col("severity") == "HIGH", F.lit("block_ip"))
            .when(F.col("severity") == "MEDIUM", F.lit("rate_limit"))
            .otherwise(F.lit("log_only")),
        )
        .withColumn(
            "mitigation_json",
            F.to_json(
                F.struct(
                    F.lit("mitigation").alias("record_type"),
                    F.current_timestamp().cast("string").alias("issued_at"),
                    "src_ip",
                    "attack_type",
                    "severity",
                    "action",
                    "description",
                    "detection_mode",
                    "dynamic_threshold",
                    "anomaly_score",
                    "confidence_score",
                    "mitigation_decision",
                )
            ),
        )
        .select(
            F.col("src_ip").alias("key"),
            F.col("mitigation_json").alias("value"),
            F.col("mitigation_decision"),
        )
    )


def format_as_mitigation_auto_only(detection_df: DataFrame) -> DataFrame:
    """
    Like format_as_mitigation but filters to only auto_mitigate decisions.
    Used for the mitigation_actions Kafka topic.
    """
    full = format_as_mitigation(detection_df)
    return (
        full
        .filter(F.col("mitigation_decision") == "auto_mitigate")
        .select("key", "value")
    )


def format_as_hitl_review(detection_df: DataFrame) -> DataFrame:
    """
    Filter detections to only hitl_review decisions.
    Used for the hitl_review Kafka topic.
    """
    full = format_as_mitigation(detection_df)
    return (
        full
        .filter(F.col("mitigation_decision") == "hitl_review")
        .select("key", "value")
    )
