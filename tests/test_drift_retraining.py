"""
Tests for drift-triggered retraining workflow.
"""

from unittest.mock import patch

from analytics.drift_monitor import maybe_retrain_if_requested


def test_retrain_not_triggered_without_drift():
    with patch("analytics.drift_monitor.subprocess.run") as run_mock:
        maybe_retrain_if_requested(False, "/tmp/dataset.csv", "label")
    run_mock.assert_not_called()


def test_retrain_triggers_with_drift_and_dataset():
    with patch("analytics.drift_monitor.subprocess.run") as run_mock:
        maybe_retrain_if_requested(True, "/tmp/dataset.csv", "label")
    run_mock.assert_called_once()
    command = run_mock.call_args[0][0]
    assert command[0].endswith("python") or command[0].endswith("python3")
    assert "ml_benchmark.py" in command[1]
