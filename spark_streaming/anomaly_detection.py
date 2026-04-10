"""
Unsupervised Anomaly Detection
==============================
Streaming-safe anomaly scoring using window-level baseline statistics.

This module complements rule-based detection by identifying unknown
traffic spikes using z-score style deviation from baseline.
"""

from pyspark.sql import DataFrame
from pyspark.sql import functions as F

from config.settings import ANOMALY_DETECTION


def detect_request_anomalies(
    dos_features: DataFrame,
    dos_baseline: DataFrame,
) -> DataFrame:
    """
    Detect unknown anomalies using request_count z-score against
    per-window baseline across all source IPs.
    """
    cfg = ANOMALY_DETECTION
    min_stddev = cfg["min_stddev"]
    high = cfg["zscore_threshold_high"]
    critical = cfg["zscore_threshold_critical"]

    joined = dos_features.join(dos_baseline, on="window", how="inner")

    with_score = (
        joined
        .withColumn("safe_stddev", F.greatest(F.col("dos_stddev"), F.lit(float(min_stddev))))
        .withColumn(
            "anomaly_score",
            (F.col("request_count") - F.col("dos_mean")) / F.col("safe_stddev"),
        )
        .withColumn("attack_type", F.lit("anomaly_unknown"))
        .withColumn(
            "severity",
            F.when(F.col("anomaly_score") >= F.lit(float(critical)), F.lit("CRITICAL"))
            .when(F.col("anomaly_score") >= F.lit(float(high)), F.lit("HIGH"))
            .otherwise(F.lit("MEDIUM")),
        )
        .withColumn("details", F.round(F.col("anomaly_score"), 3).cast("string"))
        .withColumn(
            "description",
            F.concat(
                F.lit("Anomaly score="),
                F.round(F.col("anomaly_score"), 2).cast("string"),
                F.lit(" req="),
                F.col("request_count").cast("string"),
                F.lit(" baseline="),
                F.round(F.col("dos_mean"), 2).cast("string"),
                F.lit(" from "),
                F.col("src_ip"),
            ),
        )
        .withColumn("detection_mode", F.lit("anomaly_zscore"))
    )

    return with_score.filter(F.col("anomaly_score") >= F.lit(float(high)))
