"""
Unit tests for producers/json_formatter.py
"""
import pytest
import uuid
from datetime import datetime, timezone

from producers.json_formatter import (
    format_event,
    format_batch,
    VALID_EVENT_TYPES,
    VALID_LABELS,
)


# ---- format_event: basic functionality ----

class TestFormatEvent:
    """Test format_event() with various inputs."""

    def test_complete_event_passthrough(self):
        """A fully-populated event preserves all values."""
        raw = {
            "event_id": "abc-123",
            "timestamp": "2026-03-01T12:00:00+00:00",
            "event_type": "login_failure",
            "src_ip": "10.0.0.1",
            "dst_port": 22,
            "username": "admin",
            "http_method": "POST",
            "endpoint": "/login",
            "status_code": 401,
            "user_agent": "curl/7.64",
            "bytes_sent": 256,
            "protocol": "TCP",
            "label": "brute_force",
        }
        result = format_event(raw)
        assert result["event_id"] == "abc-123"
        assert result["src_ip"] == "10.0.0.1"
        assert result["label"] == "brute_force"
        assert result["event_type"] == "login_failure"
        assert result["dst_port"] == 22

    def test_empty_dict_fills_defaults(self):
        """An empty dict gets safe defaults for every field."""
        result = format_event({})
        # event_id should be a valid UUID
        assert uuid.UUID(result["event_id"])
        assert result["src_ip"] == "0.0.0.0"
        assert result["dst_port"] == 0
        assert result["bytes_sent"] == 0
        assert result["label"] == "unknown"
        assert result["event_type"] == "page_access"  # default
        assert result["timestamp"]  # non-empty ISO string

    def test_invalid_label_defaults_to_unknown(self):
        """An unrecognised label should become 'unknown'."""
        result = format_event({"label": "not_real_label"})
        assert result["label"] == "unknown"

    def test_none_label_defaults_to_unknown(self):
        """Label=None should become 'unknown'."""
        result = format_event({"label": None})
        assert result["label"] == "unknown"

    def test_valid_labels_accepted(self):
        """Every valid label is accepted."""
        for label in VALID_LABELS:
            result = format_event({"label": label})
            assert result["label"] == label

    def test_invalid_event_type_defaults(self):
        """An invalid event_type is normalised to 'page_access'."""
        result = format_event({"event_type": "bad_type"})
        assert result["event_type"] == "page_access"

    def test_valid_event_types_accepted(self):
        """All valid event types are preserved."""
        for et in VALID_EVENT_TYPES:
            result = format_event({"event_type": et})
            assert result["event_type"] == et

    def test_http_method_uppercased(self):
        """HTTP methods should be uppercased."""
        result = format_event({"http_method": "get"})
        assert result["http_method"] == "GET"

    def test_invalid_http_method_becomes_none(self):
        """Invalid HTTP method becomes None."""
        result = format_event({"http_method": "DESTROY"})
        assert result["http_method"] is None

    def test_dst_port_coerced_to_int(self):
        """String port numbers are coerced to int."""
        result = format_event({"dst_port": "443"})
        assert result["dst_port"] == 443

    def test_dst_port_non_numeric_defaults(self):
        """Non-numeric port defaults to 0."""
        result = format_event({"dst_port": "abc"})
        assert result["dst_port"] == 0

    def test_status_code_none_when_missing(self):
        """Missing status_code defaults to None."""
        result = format_event({})
        assert result["status_code"] is None


# ---- format_batch ----

class TestFormatBatch:
    def test_batch_formats_all(self):
        batch = [{"src_ip": "1.1.1.1"}, {"src_ip": "2.2.2.2"}]
        results = format_batch(batch)
        assert len(results) == 2
        assert results[0]["src_ip"] == "1.1.1.1"
        assert results[1]["src_ip"] == "2.2.2.2"

    def test_empty_batch(self):
        assert format_batch([]) == []


# ---- schema completeness ----

class TestSchemaCompleteness:
    EXPECTED_FIELDS = {
        "event_id", "timestamp", "event_type", "src_ip", "dst_port",
        "username", "http_method", "endpoint", "status_code",
        "user_agent", "bytes_sent", "protocol", "label",
    }

    def test_all_13_fields_present(self):
        result = format_event({})
        assert set(result.keys()) == self.EXPECTED_FIELDS

    def test_no_extra_fields(self):
        result = format_event({"extra_field": "should_not_appear"})
        assert "extra_field" not in result
