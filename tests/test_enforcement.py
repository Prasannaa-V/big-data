"""
Unit tests for mitigation/enforcement.py

Uses a temporary directory so tests never touch the real data/ files.
Kafka producer is patched out.
"""
import datetime as dt
import json
import os
import tempfile
import pytest
from unittest.mock import patch, MagicMock

# We need to patch constants BEFORE the class is instantiated,
# so we import the module — not the class — then patch at module level.
import mitigation.enforcement as enf_mod


@pytest.fixture()
def tmp_data_dir(tmp_path):
    """Provide a temp dir that mimics data/."""
    return str(tmp_path)


@pytest.fixture()
def engine(tmp_data_dir):
    """Create an EnforcementEngine with patched paths and no Kafka."""
    with patch.object(enf_mod, "DATA_DIR", tmp_data_dir), \
         patch.object(enf_mod, "BLOCKLIST_FILE", os.path.join(tmp_data_dir, "blocklist.json")), \
         patch.object(enf_mod, "RATE_LIMITS_FILE", os.path.join(tmp_data_dir, "rate_limits.json")), \
         patch.object(enf_mod, "AUDIT_LOG_FILE", os.path.join(tmp_data_dir, "audit_log.jsonl")), \
         patch("mitigation.enforcement.KafkaProducer") as MockProducer:
        mock_prod = MagicMock()
        MockProducer.return_value = mock_prod
        eng = enf_mod.EnforcementEngine(kafka_servers="localhost:9092")
        yield eng


# ====================================================================
#  execute()
# ====================================================================

class TestExecute:
    def test_executes_all_actions(self, engine):
        response = {
            "src_ip": "10.0.0.1",
            "attack_type": "brute_force",
            "severity": "high",
            "response_id": "resp-test-1",
            "actions": [
                {"type": "block_ip", "duration_minutes": 15},
                {"type": "rate_limit", "requests_per_minute": 5},
                {"type": "log", "message": "test log"},
            ],
        }
        result = engine.execute(response)
        assert result["status"] == "executed"
        assert len(result["execution_log"]) == 3
        assert engine.stats["total_actions"] == 3

    def test_block_ip_action(self, engine):
        response = {
            "src_ip": "192.168.1.100",
            "actions": [{"type": "block_ip", "duration_minutes": 30}],
        }
        engine.execute(response)
        assert "192.168.1.100" in engine.blocklist
        assert engine.stats["ips_blocked"] == 1

    def test_rate_limit_action(self, engine):
        response = {
            "src_ip": "192.168.1.200",
            "actions": [{"type": "rate_limit", "requests_per_minute": 10}],
        }
        engine.execute(response)
        assert "192.168.1.200" in engine.rate_limits
        rl = engine.rate_limits["192.168.1.200"]
        assert rl["requests_per_minute"] == 10

    def test_log_action(self, engine):
        response = {
            "src_ip": "10.0.0.5",
            "actions": [{"type": "log", "message": "hello"}],
        }
        engine.execute(response)
        assert engine.stats["logs_written"] == 1

    def test_unknown_action_type_skipped(self, engine):
        response = {
            "src_ip": "10.0.0.5",
            "actions": [{"type": "send_pizza"}],
        }
        result = engine.execute(response)
        assert result["execution_log"][0]["status"] == "skipped"

    def test_audit_log_written(self, engine, tmp_data_dir):
        response = {
            "src_ip": "10.10.10.10",
            "attack_type": "dos",
            "severity": "critical",
            "response_id": "resp-audit",
            "actions": [{"type": "log", "message": "x"}],
        }
        engine.execute(response)
        audit_path = os.path.join(tmp_data_dir, "audit_log.jsonl")
        assert os.path.exists(audit_path)
        with open(audit_path) as f:
            entry = json.loads(f.readline())
        assert entry["src_ip"] == "10.10.10.10"
        assert entry["attack_type"] == "dos"


# ====================================================================
#  cleanup_expired()
# ====================================================================

class TestCleanupExpired:
    def test_expired_entry_removed(self, engine):
        # Manually add an already-expired entry
        past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat()
        with engine._lock:
            engine._blocklist["1.2.3.4"] = {
                "blocked_at": past,
                "expires_at": past,
                "duration_minutes": 1,
            }
        removed = engine.cleanup_expired()
        assert removed == 1
        assert "1.2.3.4" not in engine.blocklist

    def test_non_expired_entry_kept(self, engine):
        future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat()
        with engine._lock:
            engine._blocklist["5.6.7.8"] = {
                "blocked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "expires_at": future,
                "duration_minutes": 60,
            }
        removed = engine.cleanup_expired()
        assert removed == 0
        assert "5.6.7.8" in engine.blocklist


# ====================================================================
#  Persistence helpers
# ====================================================================

class TestPersistence:
    def test_blocklist_persisted(self, engine, tmp_data_dir):
        response = {
            "src_ip": "99.99.99.99",
            "actions": [{"type": "block_ip", "duration_minutes": 10}],
        }
        engine.execute(response)
        path = os.path.join(tmp_data_dir, "blocklist.json")
        with open(path) as f:
            data = json.load(f)
        assert "99.99.99.99" in data

    def test_rate_limits_persisted(self, engine, tmp_data_dir):
        response = {
            "src_ip": "88.88.88.88",
            "actions": [{"type": "rate_limit", "requests_per_minute": 3}],
        }
        engine.execute(response)
        path = os.path.join(tmp_data_dir, "rate_limits.json")
        with open(path) as f:
            data = json.load(f)
        assert "88.88.88.88" in data
        assert data["88.88.88.88"]["requests_per_minute"] == 3
