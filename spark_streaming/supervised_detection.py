"""
Supervised Streaming Detection
==============================

Loads a promoted sklearn pipeline from the analytics model registry and
scores micro-batches from the canonical security event stream.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

import joblib
import pandas as pd
from pyspark.sql import DataFrame

from analytics.model_registry import latest_model_path
from config.settings import CONFIDENCE_SCORING, HITL_CONFIG


DEFAULT_MODEL_PATH = os.environ.get("SUPERVISED_MODEL_PATH", "")
_MODEL_MISSING_WARNED = False

SEVERITY_BY_LABEL = {
    "normal": "LOW",
    "benign": "LOW",
    "0": "LOW",
    0: "LOW",
    1: "HIGH",
    "1": "HIGH",
    "brute_force": "HIGH",
    "dos": "CRITICAL",
    "port_scan": "MEDIUM",
    "web_scan": "MEDIUM",
    "privilege_escalation": "CRITICAL",
    "attack": "HIGH",
}


def load_supervised_model() -> Any | None:
    """Load the latest promoted model artifact if it exists."""
    candidates = [DEFAULT_MODEL_PATH, latest_model_path()]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            try:
                return joblib.load(candidate)
            except Exception:
                continue
    return None


def _prepare_features(pdf: pd.DataFrame) -> pd.DataFrame:
    frame = pdf.copy()
    for column in ["event_id", "timestamp", "label"]:
        if column in frame.columns:
            frame = frame.drop(columns=[column])
    return frame


def _predict_confidence(model: Any, features: pd.DataFrame, predictions) -> list[float]:
    if hasattr(model, "predict_proba"):
        try:
            probabilities = model.predict_proba(features)
            confidence_by_index = [float(max(row)) for row in probabilities]
            return confidence_by_index
        except Exception:
            pass
    return [0.5 for _ in range(len(predictions))]


def score_batch(batch_df: DataFrame) -> list[dict[str, str]]:
    """Return Kafka-ready key/value records for supervised detections."""
    global _MODEL_MISSING_WARNED

    model = load_supervised_model()
    if model is None:
        if not _MODEL_MISSING_WARNED:
            print("[SUPERVISED] No model artifact found. Run analytics/ml_benchmark.py to enable supervised streaming detections.")
            _MODEL_MISSING_WARNED = True
        return []

    pdf = batch_df.select(
        "src_ip",
        "event_type",
        "dst_port",
        "username",
        "http_method",
        "endpoint",
        "status_code",
        "user_agent",
        "bytes_sent",
        "protocol",
        "label",
        "event_timestamp",
    ).toPandas()

    if pdf.empty:
        return []

    features = _prepare_features(pdf)
    try:
        predicted_labels = model.predict(features)
    except Exception:
        return []

    confidences = _predict_confidence(model, features, predicted_labels)
    results: list[dict[str, str]] = []

    batch_window_start = pdf["event_timestamp"].min()
    batch_window_end = pdf["event_timestamp"].max()

    for row, predicted_label, confidence in zip(pdf.to_dict(orient="records"), predicted_labels, confidences):
        label_text = str(predicted_label)
        severity = SEVERITY_BY_LABEL.get(predicted_label, SEVERITY_BY_LABEL.get(label_text.lower(), "HIGH"))
        normalized_label = label_text.lower()
        is_attack = normalized_label not in ("normal", "benign", "0") and severity != "LOW"

        confidence_score = round(float(confidence) * 100.0, 2)
        auto_threshold = float(CONFIDENCE_SCORING.get("auto_mitigate_threshold", 55))
        hitl_threshold = float(CONFIDENCE_SCORING.get("hitl_review_threshold", 40))
        hitl_enabled = bool(HITL_CONFIG.get("enabled", True))

        if not is_attack:
            mitigation_decision = "log_only"
        elif confidence_score >= auto_threshold:
            mitigation_decision = "auto_mitigate"
        elif confidence_score >= hitl_threshold and hitl_enabled:
            mitigation_decision = "hitl_review"
        elif confidence_score >= hitl_threshold:
            mitigation_decision = "auto_mitigate"
        else:
            mitigation_decision = "log_only"

        payload = {
            "record_type": "supervised_prediction",
            "is_attack": is_attack,
            "alert_time": datetime.now(timezone.utc).isoformat(),
            "src_ip": row.get("src_ip", "unknown"),
            "attack_type": normalized_label,
            "severity": severity,
            "window_start": str(batch_window_start),
            "window_end": str(batch_window_end),
            "details": f"predicted={label_text}",
            "description": f"Supervised model predicted {label_text} with confidence {confidence:.3f}",
            "detection_mode": "supervised_model",
            "prediction_confidence": float(confidence),
            "confidence_score": confidence_score,
            "mitigation_decision": mitigation_decision,
            "predicted_label": label_text,
        }
        results.append({"key": str(row.get("src_ip", "unknown")), "value": json.dumps(payload)})

    return results
