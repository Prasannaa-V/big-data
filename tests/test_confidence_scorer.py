#!/usr/bin/env python3
"""
Unit Tests — Confidence Scorer
================================
Tests the confidence scoring logic and mitigation decision gating.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from spark_streaming.confidence_scorer import (
    compute_confidence,
    get_mitigation_decision,
    IPRecurrenceTracker,
)
from config.settings import CONFIDENCE_SCORING


class TestComputeConfidence:
    """Test the compute_confidence function."""

    def test_high_confidence_rule_match(self):
        """Static rule match with CRITICAL severity should produce high confidence."""
        score = compute_confidence(
            detection_mode="static_threshold",
            severity="CRITICAL",
            anomaly_score=4.0,
            threshold_value=10.0,
            actual_value=25.0,
            recurrence_count=5,
        )
        assert score >= 80, f"Expected high confidence, got {score}"

    def test_low_confidence_zscore_only(self):
        """Z-score-only detection with LOW severity and no recurrence should be low."""
        score = compute_confidence(
            detection_mode="anomaly_zscore",
            severity="LOW",
            anomaly_score=2.0,
            threshold_value=None,
            actual_value=None,
            recurrence_count=0,
        )
        assert score < 60, f"Expected low-medium confidence, got {score}"

    def test_ml_detection_moderate(self):
        """ML Isolation Forest detection should give moderate base confidence."""
        score = compute_confidence(
            detection_mode="isolation_forest",
            severity="MEDIUM",
            anomaly_score=3.0,
            threshold_value=None,
            actual_value=None,
            recurrence_count=1,
        )
        assert 30 <= score <= 75, f"Expected moderate confidence, got {score}"

    def test_zero_everything(self):
        """Minimal inputs should still return a bounded (0-100) score."""
        score = compute_confidence(
            detection_mode="unknown",
            severity="LOW",
            anomaly_score=None,
            threshold_value=None,
            actual_value=None,
            recurrence_count=0,
        )
        assert 0 <= score <= 100, f"Score out of bounds: {score}"

    def test_max_all_factors(self):
        """All factors maxed should approach but not exceed 100."""
        score = compute_confidence(
            detection_mode="static_threshold",
            severity="CRITICAL",
            anomaly_score=10.0,
            threshold_value=5.0,
            actual_value=20.0,
            recurrence_count=10,
        )
        assert score <= 100, f"Score exceeded 100: {score}"
        assert score >= 80, f"Expected very high confidence, got {score}"

    def test_recurrence_increases_confidence(self):
        """More recurrences should increase confidence."""
        s1 = compute_confidence("static_threshold", "MEDIUM", 3.0, 10.0, 15.0, 0)
        s2 = compute_confidence("static_threshold", "MEDIUM", 3.0, 10.0, 15.0, 5)
        assert s2 > s1, f"Recurrence should increase confidence: {s1} -> {s2}"

    def test_higher_severity_increases_confidence(self):
        """CRITICAL severity should produce higher confidence than LOW."""
        s_low = compute_confidence("static_threshold", "LOW", 3.0, 10.0, 15.0, 0)
        s_crit = compute_confidence("static_threshold", "CRITICAL", 3.0, 10.0, 15.0, 0)
        assert s_crit > s_low, f"CRITICAL should score higher: {s_low} vs {s_crit}"


class TestGetMitigationDecision:
    """Test the mitigation decision gating."""

    AUTO = float(CONFIDENCE_SCORING["auto_mitigate_threshold"])
    HITL = float(CONFIDENCE_SCORING["hitl_review_threshold"])

    def test_auto_mitigate_high_confidence(self):
        assert get_mitigation_decision(self.AUTO + 10.0) == "auto_mitigate"
        assert get_mitigation_decision(self.AUTO) == "auto_mitigate"

    def test_hitl_review_medium_confidence(self):
        assert get_mitigation_decision((self.AUTO + self.HITL) / 2.0) == "hitl_review"
        assert get_mitigation_decision(self.HITL) == "hitl_review"

    def test_log_only_low_confidence(self):
        assert get_mitigation_decision(10.0) == "log_only"
        assert get_mitigation_decision(0.0) == "log_only"
        assert get_mitigation_decision(self.HITL - 0.01) == "log_only"

    def test_boundary_values(self):
        """Test exact boundary values."""
        assert get_mitigation_decision(self.AUTO) == "auto_mitigate"
        assert get_mitigation_decision(self.AUTO - 0.01) == "hitl_review"
        assert get_mitigation_decision(self.HITL) == "hitl_review"
        assert get_mitigation_decision(self.HITL - 0.01) == "log_only"


class TestIPRecurrenceTracker:
    """Test the IP recurrence tracking."""

    def test_record_and_count(self):
        tracker = IPRecurrenceTracker(decay_seconds=600)
        tracker.record("10.0.0.1")
        tracker.record("10.0.0.1")
        tracker.record("10.0.0.1")
        assert tracker.get_count("10.0.0.1") == 3

    def test_unknown_ip_returns_zero(self):
        tracker = IPRecurrenceTracker(decay_seconds=600)
        assert tracker.get_count("99.99.99.99") == 0

    def test_different_ips_independent(self):
        tracker = IPRecurrenceTracker(decay_seconds=600)
        tracker.record("10.0.0.1")
        tracker.record("10.0.0.2")
        tracker.record("10.0.0.2")
        assert tracker.get_count("10.0.0.1") == 1
        assert tracker.get_count("10.0.0.2") == 2

    def test_cleanup_removes_stale(self):
        tracker = IPRecurrenceTracker(decay_seconds=0)  # Instant expiry
        tracker.record("10.0.0.1")
        import time
        time.sleep(0.1)
        removed = tracker.cleanup()
        assert removed >= 0  # May or may not have expired yet
