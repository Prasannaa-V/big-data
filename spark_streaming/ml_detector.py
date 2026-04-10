"""
ML-Based Anomaly Detector — Isolation Forest
==============================================
Core secondary detection pipeline using scikit-learn's
IsolationForest for catching zero-day and stealthy attacks
that rule-based detection misses.

Features:
  - Trains on recent normal traffic baselines
  - Detects anomalies using unsupervised learning
  - Auto-retrains every N micro-batches
  - Gracefully degrades if scikit-learn is unavailable

Integration:
  Used as a foreachBatch handler in the stream processor.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any

import numpy as np

from pyspark.sql import DataFrame
from pyspark.sql import functions as F

from config.settings import ML_DETECTION

# Try importing sklearn — graceful degradation if unavailable
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("[ML] WARNING: scikit-learn not available. ML detection disabled.")


# =====================================================================
#  ML Model Manager (singleton, thread-safe)
# =====================================================================

class IsolationForestDetector:
    """
    Manages an Isolation Forest model that is trained on recent
    network traffic features and detects anomalous patterns.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._model: Any = None
        self._scaler: Any = None
        self._is_trained = False
        self._batch_count = 0
        self._training_buffer: deque[np.ndarray] = deque(
            maxlen=5000  # Keep last 5000 samples for training
        )
        self._config = ML_DETECTION
        self._feature_cols = self._config["features"]
        self._stats = {
            "batches_processed": 0,
            "samples_trained_on": 0,
            "anomalies_detected": 0,
            "retrains": 0,
            "last_retrain_time": None,
        }

    @property
    def is_available(self) -> bool:
        return SKLEARN_AVAILABLE and self._config.get("enabled", True)

    @property
    def is_trained(self) -> bool:
        return self._is_trained

    @property
    def stats(self) -> dict:
        with self._lock:
            return dict(self._stats)

    def add_training_data(self, feature_vectors: np.ndarray) -> None:
        """Add feature vectors to the training buffer."""
        with self._lock:
            for row in feature_vectors:
                self._training_buffer.append(row)

    def _should_retrain(self) -> bool:
        """Check if it's time to retrain the model."""
        interval = self._config["retrain_interval_batches"]
        min_samples = self._config["min_training_samples"]
        return (
            self._batch_count % interval == 0
            and len(self._training_buffer) >= min_samples
        )

    def train(self) -> bool:
        """
        Train (or retrain) the Isolation Forest model using buffered data.
        Returns True if training succeeded.
        """
        if not SKLEARN_AVAILABLE:
            return False

        with self._lock:
            if len(self._training_buffer) < self._config["min_training_samples"]:
                return False

            # Convert buffer to numpy array
            X = np.array(list(self._training_buffer))

            # Fit scaler
            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)

            # Train Isolation Forest
            model = IsolationForest(
                n_estimators=self._config["n_estimators"],
                contamination=self._config["contamination"],
                random_state=42,
                n_jobs=-1,
            )
            model.fit(X_scaled)

            self._model = model
            self._scaler = scaler
            self._is_trained = True
            self._stats["retrains"] += 1
            self._stats["samples_trained_on"] = len(X)
            self._stats["last_retrain_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ")

            return True

    def predict(self, feature_vectors: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """
        Predict anomaly scores for feature vectors.

        Returns:
            (predictions, scores) where:
            - predictions: 1 = normal, -1 = anomaly
            - scores: anomaly scores (more negative = more anomalous)
        """
        if not self._is_trained or self._model is None:
            return np.ones(len(feature_vectors)), np.zeros(len(feature_vectors))

        with self._lock:
            X_scaled = self._scaler.transform(feature_vectors)
            predictions = self._model.predict(X_scaled)
            scores = self._model.decision_function(X_scaled)

        return predictions, scores

    def process_batch(self, batch_df: DataFrame, batch_id: int) -> DataFrame | None:
        """
        Process a micro-batch: extract features, train if needed, predict.

        Returns a DataFrame of detected anomalies, or None.
        """
        if not self.is_available or batch_df.isEmpty():
            return None

        self._batch_count += 1
        self._stats["batches_processed"] = self._batch_count

        # Extract feature columns that exist in this DataFrame
        available_features = [c for c in self._feature_cols if c in batch_df.columns]
        if not available_features:
            return None

        # Collect features to driver (small batches in stream processing)
        try:
            # Add default 0 for missing features
            df_with_features = batch_df
            for feat in self._feature_cols:
                if feat not in df_with_features.columns:
                    df_with_features = df_with_features.withColumn(feat, F.lit(0.0))

            rows = df_with_features.select(
                "window", "src_ip",
                *[F.col(c).cast("double").alias(c) for c in self._feature_cols]
            ).collect()

            if not rows:
                return None

            # Extract feature matrix
            feature_matrix = np.array([
                [float(row[c] or 0) for c in self._feature_cols]
                for row in rows
            ])

            # Add to training buffer
            self.add_training_data(feature_matrix)

            # Check if we should retrain
            if self._should_retrain():
                success = self.train()
                if success:
                    print(f"[ML] Isolation Forest retrained on {self._stats['samples_trained_on']} samples")

            # Predict if model is trained
            if not self._is_trained:
                return None

            predictions, scores = self.predict(feature_matrix)

            # Find anomalies
            anomaly_indices = np.where(predictions == -1)[0]
            if len(anomaly_indices) == 0:
                return None

            self._stats["anomalies_detected"] += len(anomaly_indices)

            # Build anomaly results
            spark = batch_df.sparkSession
            anomaly_rows = []
            for idx in anomaly_indices:
                row = rows[idx]
                score = float(scores[idx])
                # Convert IF score to a positive anomaly score
                # IF scores are negative for anomalies, so negate and scale
                anomaly_magnitude = max(0.0, -score * 10.0)

                anomaly_rows.append({
                    "window": row["window"],
                    "src_ip": row["src_ip"],
                    "attack_type": "ml_anomaly",
                    "severity": "HIGH" if anomaly_magnitude > 5.0 else "MEDIUM",
                    "details": str(round(anomaly_magnitude, 3)),
                    "description": (
                        f"ML anomaly: IF_score={score:.3f} "
                        f"magnitude={anomaly_magnitude:.2f} "
                        f"from {row['src_ip']}"
                    ),
                    "detection_mode": "isolation_forest",
                    "anomaly_score": anomaly_magnitude,
                    "dynamic_threshold": float(self._config["score_threshold"]),
                    "confidence_score": 0.0,  # Will be filled by confidence scorer
                    "mitigation_decision": "log_only",
                })

            if not anomaly_rows:
                return None

            # Create DataFrame from anomaly rows
            return spark.createDataFrame(anomaly_rows)

        except Exception as exc:
            print(f"[ML] Error in batch processing: {exc}")
            return None


# Singleton instance
_detector = IsolationForestDetector()


def get_ml_detector() -> IsolationForestDetector:
    """Return the global Isolation Forest detector."""
    return _detector
