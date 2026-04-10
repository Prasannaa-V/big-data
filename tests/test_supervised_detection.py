"""
Tests for supervised streaming detection helpers.
"""

from datetime import datetime, timezone

import pandas as pd
import pytest
from pyspark.sql import SparkSession

import spark_streaming.supervised_detection as sup


class DummyModel:
    def predict(self, features):
        predictions = []
        for _, row in features.iterrows():
            if row.get("src_ip") == "10.0.0.2":
                predictions.append("dos")
            else:
                predictions.append("normal")
        return predictions

    def predict_proba(self, features):
        probabilities = []
        for _, row in features.iterrows():
            if row.get("src_ip") == "10.0.0.2":
                probabilities.append([0.1, 0.9])
            else:
                probabilities.append([0.95, 0.05])
        return probabilities


@pytest.fixture(scope="module")
def spark():
    session = (
        SparkSession.builder
        .master("local[1]")
        .appName("SupervisedDetectionTests")
        .getOrCreate()
    )
    yield session
    session.stop()


def test_score_batch_emits_only_malicious_predictions(monkeypatch, spark):
    monkeypatch.setattr(sup, "load_supervised_model", lambda: DummyModel())

    pdf = pd.DataFrame([
        {
            "src_ip": "10.0.0.1",
            "event_type": "page_access",
            "dst_port": 80,
            "username": "user1",
            "http_method": "GET",
            "endpoint": "/home",
            "status_code": 200,
            "user_agent": "Mozilla/5.0",
            "bytes_sent": 1000,
            "protocol": "HTTP",
            "label": "normal",
            "event_timestamp": datetime.now(timezone.utc),
        },
        {
            "src_ip": "10.0.0.2",
            "event_type": "page_access",
            "dst_port": 80,
            "username": "user2",
            "http_method": "GET",
            "endpoint": "/admin",
            "status_code": 200,
            "user_agent": "curl/7.68",
            "bytes_sent": 1200,
            "protocol": "HTTP",
            "label": "normal",
            "event_timestamp": datetime.now(timezone.utc),
        },
    ])

    batch_df = spark.createDataFrame(pdf)
    records = sup.score_batch(batch_df)

    assert len(records) == 1
    assert records[0]["key"] == "10.0.0.2"
    assert "dos" in records[0]["value"]
    assert "supervised_model" in records[0]["value"]
