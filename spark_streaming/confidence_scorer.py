"""
Confidence Scoring Engine
==========================
Computes a 0–100 confidence score for each detection to gate
mitigation actions and prevent false-positive auto-blocks.

Confidence determines the mitigation decision:
  - >= auto_mitigate_threshold (85)  → auto-mitigate immediately
  - >= hitl_review_threshold  (50)   → hold for human-in-the-loop review
  - < hitl_review_threshold          → log only, no action

The score is a weighted combination of:
  1. Rule match strength (static threshold hit = high base)
  2. Anomaly score magnitude (z-score or IF score)
  3. Severity level multiplier
  4. IP recurrence history (repeat offenders score higher)
  5. Threshold overshoot ratio (how far above the threshold)
"""

from __future__ import annotations

import threading
import time
from typing import Any

from pyspark.sql import DataFrame
from pyspark.sql import functions as F
from pyspark.sql.types import DoubleType, StringType

from config.settings import CONFIDENCE_SCORING, HITL_CONFIG


# =====================================================================
#  In-memory IP recurrence tracker (shared across batches)
# =====================================================================

class IPRecurrenceTracker:
    """Thread-safe tracker for IP recurrence across detection windows."""

    def __init__(self, decay_seconds: int = 600):
        self._lock = threading.Lock()
        self._history: dict[str, list[float]] = {}  # ip → list of timestamps
        self._decay_seconds = decay_seconds

    def record(self, src_ip: str) -> None:
        """Record a detection event for an IP."""
        now = time.time()
        with self._lock:
            if src_ip not in self._history:
                self._history[src_ip] = []
            self._history[src_ip].append(now)
            # Prune old entries
            cutoff = now - self._decay_seconds
            self._history[src_ip] = [
                t for t in self._history[src_ip] if t > cutoff
            ]

    def get_count(self, src_ip: str) -> int:
        """Get the number of recent detections for an IP."""
        now = time.time()
        cutoff = now - self._decay_seconds
        with self._lock:
            if src_ip not in self._history:
                return 0
            self._history[src_ip] = [
                t for t in self._history[src_ip] if t > cutoff
            ]
            return len(self._history[src_ip])

    def cleanup(self) -> int:
        """Remove all expired entries. Returns number of IPs cleaned."""
        now = time.time()
        cutoff = now - self._decay_seconds
        removed = 0
        with self._lock:
            stale = [
                ip for ip, ts_list in self._history.items()
                if all(t <= cutoff for t in ts_list)
            ]
            for ip in stale:
                del self._history[ip]
                removed += 1
        return removed


# Singleton tracker instance
_recurrence_tracker = IPRecurrenceTracker()


def get_recurrence_tracker() -> IPRecurrenceTracker:
    """Return the global IP recurrence tracker."""
    return _recurrence_tracker


# =====================================================================
#  Confidence scoring — Spark UDF-compatible logic
# =====================================================================

def compute_confidence(
    detection_mode: str,
    severity: str,
    anomaly_score: float | None,
    threshold_value: float | None,
    actual_value: float | None,
    recurrence_count: int = 0,
) -> float:
    """
    Compute a 0–100 confidence score for a single detection.

    Parameters
    ----------
    detection_mode : str
        How the detection was made: static_threshold, adaptive_threshold,
        anomaly_zscore, isolation_forest
    severity : str
        CRITICAL, HIGH, MEDIUM, LOW
    anomaly_score : float | None
        Z-score or IF anomaly score (higher = more anomalous)
    threshold_value : float | None
        The detection threshold that was exceeded
    actual_value : float | None
        The actual metric value observed
    recurrence_count : int
        How many times this IP has been detected recently
    """
    cfg = CONFIDENCE_SCORING
    weights = cfg["weights"]
    sev_mult = cfg["severity_multipliers"]

    # --- Factor 1: Rule match strength (0–100) ---
    rule_score = 0.0
    if detection_mode in ("static_threshold", "adaptive_threshold"):
        rule_score = 100.0  # Strong base — rule definitively matched
    elif detection_mode == "isolation_forest":
        rule_score = 70.0   # ML detections get moderate-high base
    elif detection_mode == "anomaly_zscore":
        rule_score = 60.0   # Z-score gets moderate base

    # --- Factor 2: Anomaly score magnitude (0–100) ---
    anomaly_factor = 0.0
    if anomaly_score is not None:
        # Normalize: z-score of 2.5 → 50, 4.0 → 80, 6.0+ → 100
        anomaly_factor = min(100.0, max(0.0, anomaly_score * 20.0))

    # --- Factor 3: Severity multiplier (0–100) ---
    sev_key = (severity or "MEDIUM").upper()
    severity_factor = sev_mult.get(sev_key, 0.5) * 100.0

    # --- Factor 4: Recurrence bonus (0–100) ---
    # 1 occurrence = 20, 3+ = 60, 5+ = 100
    recurrence_factor = min(100.0, recurrence_count * 20.0)

    # --- Factor 5: Threshold overshoot ratio (0–100) ---
    overshoot_factor = 40.0  # Default for static rules (they exceeded their threshold)
    if threshold_value and actual_value and threshold_value > 0:
        ratio = actual_value / threshold_value
        # ratio of 1.0 = at threshold (0), 2.0 = 2x over (50), 3.0+ = (100)
        overshoot_factor = min(100.0, max(0.0, (ratio - 1.0) * 50.0))

    # --- Weighted combination ---
    confidence = (
        weights["rule_match"] * rule_score
        + weights["anomaly_score"] * anomaly_factor
        + weights["severity"] * severity_factor
        + weights["recurrence"] * recurrence_factor
        + weights["threshold_overshoot"] * overshoot_factor
    )

    return round(min(100.0, max(0.0, confidence)), 2)


def get_mitigation_decision(confidence: float) -> str:
    """
    Map confidence score to a mitigation decision.

    Returns: 'auto_mitigate', 'hitl_review', or 'log_only'
    """
    cfg = CONFIDENCE_SCORING
    if confidence >= cfg["auto_mitigate_threshold"]:
        return "auto_mitigate"
    elif confidence >= cfg["hitl_review_threshold"]:
        if HITL_CONFIG.get("enabled", True):
            return "hitl_review"
        else:
            # HITL disabled → treat as auto_mitigate
            return "auto_mitigate"
    else:
        return "log_only"


# =====================================================================
#  Spark DataFrame enrichment
# =====================================================================

@F.udf(returnType=DoubleType())
def _confidence_udf(src_ip, detection_mode, severity, anomaly_score, threshold_value, actual_value):
    tracker = get_recurrence_tracker()
    if src_ip:
        tracker.record(src_ip)
        count = tracker.get_count(src_ip)
    else:
        count = 0
    return compute_confidence(
        detection_mode=detection_mode,
        severity=severity,
        anomaly_score=anomaly_score,
        threshold_value=threshold_value,
        actual_value=actual_value,
        recurrence_count=count
    )

def add_confidence_scores(detection_df: DataFrame) -> DataFrame:
    """
    Enrich a detection DataFrame with confidence_score and
    mitigation_decision columns using the Python-based scoring engine
    to support stateful IP recurrence tracking.
    """
    df = detection_df

    # Ensure required columns exist with defaults
    if "detection_mode" not in df.columns:
        df = df.withColumn("detection_mode", F.lit("static_threshold"))
    if "anomaly_score" not in df.columns:
        df = df.withColumn("anomaly_score", F.lit(None).cast("double"))
    if "dynamic_threshold" not in df.columns:
        df = df.withColumn("dynamic_threshold", F.lit(None).cast("double"))

    # Compute confidence via UDF
    details_val = F.when(F.col("details").cast("double").isNotNull(), F.col("details").cast("double")).otherwise(F.lit(None).cast("double"))
    
    df = df.withColumn(
        "confidence_score",
        _confidence_udf(
            F.col("src_ip"),
            F.col("detection_mode"),
            F.col("severity"),
            F.col("anomaly_score"),
            F.col("dynamic_threshold"),
            details_val
        )
    )

    cfg = CONFIDENCE_SCORING
    auto_thresh = float(cfg["auto_mitigate_threshold"])
    hitl_thresh = float(cfg["hitl_review_threshold"])
    hitl_enabled = HITL_CONFIG.get("enabled", True)

    # Mitigation decision
    if hitl_enabled:
        decision_col = (
            F.when(F.col("confidence_score") >= F.lit(auto_thresh), F.lit("auto_mitigate"))
            .when(F.col("confidence_score") >= F.lit(hitl_thresh), F.lit("hitl_review"))
            .otherwise(F.lit("log_only"))
        )
    else:
        decision_col = (
            F.when(F.col("confidence_score") >= F.lit(hitl_thresh), F.lit("auto_mitigate"))
            .otherwise(F.lit("log_only"))
        )

    return df.withColumn("mitigation_decision", decision_col)
