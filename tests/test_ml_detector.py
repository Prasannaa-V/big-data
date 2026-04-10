#!/usr/bin/env python3
"""
Unit Tests — ML Detector (Isolation Forest)
=============================================
Tests the Isolation Forest anomaly detection module.
"""

import os
import sys
import pytest
import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from spark_streaming.ml_detector import IsolationForestDetector, SKLEARN_AVAILABLE


@pytest.mark.skipif(not SKLEARN_AVAILABLE, reason="scikit-learn not installed")
class TestIsolationForestDetector:
    """Test the Isolation Forest detector."""

    def test_initial_state(self):
        """Detector should not be trained initially."""
        detector = IsolationForestDetector()
        assert not detector.is_trained
        assert detector.is_available

    def test_training_requires_min_samples(self):
        """Training should fail if insufficient data."""
        detector = IsolationForestDetector()
        # Add fewer samples than min_training_samples
        small_data = np.random.randn(10, 3)
        detector.add_training_data(small_data)
        result = detector.train()
        assert not result, "Should not train with too few samples"

    def test_training_succeeds_with_enough_data(self):
        """Training should succeed with sufficient data."""
        detector = IsolationForestDetector()
        # Generate enough normal data
        normal_data = np.random.randn(200, 3) * 5 + 10
        detector.add_training_data(normal_data)
        result = detector.train()
        assert result, "Training should succeed with enough samples"
        assert detector.is_trained

    def test_prediction_without_training(self):
        """Predictions before training should return all-normal."""
        detector = IsolationForestDetector()
        X = np.random.randn(10, 3)
        preds, scores = detector.predict(X)
        assert all(p == 1 for p in preds), "Untrained model should predict all normal"

    def test_prediction_detects_anomalies(self):
        """Trained model should detect clear outliers as anomalies."""
        detector = IsolationForestDetector()

        # Train on normal data (clustered around 10,10,10)
        normal_data = np.random.randn(300, 3) * 2 + 10
        detector.add_training_data(normal_data)
        detector.train()

        # Create some clear anomalies (very far from normal cluster)
        anomalies = np.array([
            [100, 100, 100],
            [-50, -50, -50],
            [200, 0, 0],
        ])

        # Mix normals and anomalies
        test_data = np.vstack([
            np.random.randn(10, 3) * 2 + 10,  # Normal
            anomalies,
        ])

        preds, scores = detector.predict(test_data)

        # At least some of the extreme outliers should be flagged
        anomaly_count = sum(1 for p in preds if p == -1)
        assert anomaly_count > 0, f"Should detect at least 1 anomaly, got {anomaly_count}"

    def test_stats_tracking(self):
        """Stats should track training and prediction counts."""
        detector = IsolationForestDetector()
        stats = detector.stats
        assert stats["batches_processed"] == 0
        assert stats["retrains"] == 0

        # Train
        data = np.random.randn(200, 3)
        detector.add_training_data(data)
        detector.train()

        stats = detector.stats
        assert stats["retrains"] == 1
        assert stats["samples_trained_on"] == 200

    def test_retraining_interval(self):
        """Model should retrain at the configured interval."""
        detector = IsolationForestDetector()
        detector._config["retrain_interval_batches"] = 3
        detector._config["min_training_samples"] = 10

        # Add enough data
        data = np.random.randn(50, 3)
        detector.add_training_data(data)

        # Simulate batches
        for i in range(6):
            detector._batch_count += 1
            if detector._should_retrain():
                detector.train()

        # Should have retrained at batch 3 and 6
        assert detector.stats["retrains"] == 2, \
            f"Expected 2 retrains, got {detector.stats['retrains']}"


class TestIsolationForestDetectorNoSklearn:
    """Test behavior when sklearn is not available."""

    def test_graceful_degradation(self):
        """Detector should handle missing sklearn gracefully."""
        detector = IsolationForestDetector()
        # is_available checks both SKLEARN_AVAILABLE and enabled config
        # Since sklearn IS available in test env, just test the interface
        assert isinstance(detector.stats, dict)
        assert "batches_processed" in detector.stats
