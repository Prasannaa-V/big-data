"""
Feature Extraction Module
=========================
Computes time-window-based aggregation features from the raw
security event stream.  Each function returns a streaming DataFrame
with windowed features for a specific detection dimension.

Features extracted:
  - Failed login count per IP per window    (brute force)
  - Request count per IP per window         (DoS)
  - Unique destination ports per IP         (port scan)
  - HTTP 404 count per IP                   (web scan)
  - Sensitive-endpoint access count per IP  (privilege escalation)
"""

from pyspark.sql import DataFrame
from pyspark.sql import functions as F

from config.settings import SENSITIVE_ENDPOINTS


# =====================================================================
#  Brute-force features
# =====================================================================

def extract_brute_force_features(
    events: DataFrame,
    window_duration: str = "60 seconds",
    slide_duration: str = "10 seconds",
) -> DataFrame:
    """
    Aggregate failed login events per source IP within a sliding window.

    Returns columns:
        window, src_ip, failed_login_count, targeted_users, first_seen, last_seen
    """
    return (
        events
        .filter(F.col("event_type") == "login_failure")
        .groupBy(
            F.window("event_timestamp", window_duration, slide_duration),
            F.col("src_ip"),
        )
        .agg(
            F.count("*").alias("failed_login_count"),
            F.min("event_timestamp").alias("first_seen"),
            F.max("event_timestamp").alias("last_seen"),
            F.approx_count_distinct("username").alias("unique_users_targeted"),
        )
    )


# =====================================================================
#  DoS / flooding features
# =====================================================================

def extract_dos_features(
    events: DataFrame,
    window_duration: str = "10 seconds",
    slide_duration: str = "5 seconds",
) -> DataFrame:
    """
    Aggregate total request count per source IP in a short sliding window.

    Returns columns:
        window, src_ip, request_count, avg_bytes, error_count
    """
    return (
        events
        .groupBy(
            F.window("event_timestamp", window_duration, slide_duration),
            F.col("src_ip"),
        )
        .agg(
            F.count("*").alias("request_count"),
            F.avg("bytes_sent").alias("avg_bytes"),
            F.sum(
                F.when(F.col("status_code") >= 500, 1).otherwise(0)
            ).alias("server_error_count"),
        )
    )


# =====================================================================
#  Port-scan features
# =====================================================================

def extract_port_scan_features(
    events: DataFrame,
    window_duration: str = "30 seconds",
    slide_duration: str = "10 seconds",
) -> DataFrame:
    """
    Count unique destination ports per source IP.

    Returns columns:
        window, src_ip, unique_ports, port_list
    """
    return (
        events
        .filter(F.col("event_type") == "connection_attempt")
        .groupBy(
            F.window("event_timestamp", window_duration, slide_duration),
            F.col("src_ip"),
        )
        .agg(
            F.approx_count_distinct("dst_port").alias("unique_ports"),
            F.count("*").alias("connection_attempts"),
        )
    )


# =====================================================================
#  Web-scan features (404 storms)
# =====================================================================

def extract_web_scan_features(
    events: DataFrame,
    window_duration: str = "60 seconds",
    slide_duration: str = "10 seconds",
) -> DataFrame:
    """
    Count HTTP 404 responses per source IP.

    Returns columns:
        window, src_ip, error_404_count, scanned_paths
    """
    return (
        events
        .filter(F.col("status_code") == 404)
        .groupBy(
            F.window("event_timestamp", window_duration, slide_duration),
            F.col("src_ip"),
        )
        .agg(
            F.count("*").alias("error_404_count"),
            F.approx_count_distinct("endpoint").alias("unique_paths_scanned"),
        )
    )


# =====================================================================
#  Privilege-escalation features
# =====================================================================


def extract_privilege_escalation_features(
    events: DataFrame,
    window_duration: str = "120 seconds",
    slide_duration: str = "30 seconds",
) -> DataFrame:
    """
    Count accesses to sensitive/admin endpoints per source IP.

    Returns columns:
        window, src_ip, sensitive_access_count, accessed_endpoints
    """
    return (
        events
        .filter(F.col("endpoint").isin(SENSITIVE_ENDPOINTS))
        .groupBy(
            F.window("event_timestamp", window_duration, slide_duration),
            F.col("src_ip"),
        )
        .agg(
            F.count("*").alias("sensitive_access_count"),
            F.approx_count_distinct("endpoint").alias("unique_endpoints"),
            F.approx_count_distinct("username").alias("unique_usernames"),
        )
    )


# =====================================================================
#  Baseline statistics for adaptive / anomaly detection
# =====================================================================

def extract_window_baseline_stats(
    features_df: DataFrame,
    metric_col: str,
    prefix: str,
) -> DataFrame:
    """
    Compute window-level baseline stats for a metric across all source IPs.

    Output columns:
      - window
      - <prefix>_mean
      - <prefix>_stddev
      - <prefix>_sample_size
    """
    return (
        features_df
        .groupBy("window")
        .agg(
            F.avg(metric_col).alias(f"{prefix}_mean"),
            F.coalesce(F.stddev_pop(metric_col), F.lit(0.0)).alias(f"{prefix}_stddev"),
            F.count("*").alias(f"{prefix}_sample_size"),
        )
    )
