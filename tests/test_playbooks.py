"""
Unit tests for mitigation/playbooks.py
"""
import pytest

from mitigation.playbooks import get_playbook, build_response, PLAYBOOKS


# ---- get_playbook ----

class TestGetPlaybook:
    """Test playbook retrieval for all known attack types."""

    KNOWN_TYPES = ["brute_force", "dos", "port_scan", "web_scan", "privilege_escalation"]

    @pytest.mark.parametrize("attack_type", KNOWN_TYPES)
    def test_known_attack_type_returns_playbook(self, attack_type):
        pb = get_playbook(attack_type)
        assert "description" in pb
        assert "actions" in pb
        assert isinstance(pb["actions"], list)
        assert len(pb["actions"]) >= 1

    def test_unknown_attack_type_returns_fallback(self):
        pb = get_playbook("alien_invasion")
        assert "Unknown attack type" in pb["description"]
        assert any(a["type"] == "log" for a in pb["actions"])

    def test_empty_string_returns_fallback(self):
        pb = get_playbook("")
        assert "Unknown attack type" in pb["description"]

    def test_brute_force_blocks_and_rate_limits(self):
        pb = get_playbook("brute_force")
        types = [a["type"] for a in pb["actions"]]
        assert "block_ip" in types
        assert "rate_limit" in types

    def test_dos_has_aggressive_rate_limit(self):
        pb = get_playbook("dos")
        rl = next(a for a in pb["actions"] if a["type"] == "rate_limit")
        assert rl["requests_per_minute"] <= 1  # very aggressive

    def test_privilege_escalation_long_block(self):
        pb = get_playbook("privilege_escalation")
        block = next(a for a in pb["actions"] if a["type"] == "block_ip")
        assert block["duration_minutes"] >= 120

    def test_every_playbook_has_log_action(self):
        """Every playbook should include at least one log action."""
        for attack_type, pb in PLAYBOOKS.items():
            log_actions = [a for a in pb["actions"] if a["type"] == "log"]
            assert len(log_actions) >= 1, f"{attack_type} missing log action"


# ---- build_response ----

class TestBuildResponse:
    """Test build_response() structures."""

    def _make_response(self, **overrides):
        defaults = {
            "src_ip": "10.0.0.99",
            "attack_type": "brute_force",
            "severity": "high",
        }
        defaults.update(overrides)
        return build_response(**defaults)

    def test_required_keys_present(self):
        resp = self._make_response()
        required = {
            "response_id", "issued_at", "alert_time", "src_ip",
            "attack_type", "severity", "description", "playbook_name",
            "playbook_description", "actions", "status",
        }
        assert required.issubset(set(resp.keys()))

    def test_src_ip_preserved(self):
        resp = self._make_response(src_ip="192.168.1.1")
        assert resp["src_ip"] == "192.168.1.1"

    def test_status_is_pending(self):
        resp = self._make_response()
        assert resp["status"] == "pending"

    def test_actions_come_from_playbook(self):
        resp = self._make_response(attack_type="dos")
        pb = get_playbook("dos")
        assert resp["actions"] == pb["actions"]

    def test_custom_description(self):
        resp = self._make_response(description="test desc")
        assert resp["description"] == "test desc"

    def test_alert_time_defaults_to_issued_at_range(self):
        resp = self._make_response()
        # Both timestamps should be very close (same second)
        assert resp["alert_time"][:16] == resp["issued_at"][:16]

    def test_explicit_alert_time(self):
        resp = self._make_response(alert_time="2026-01-01T00:00:00+00:00")
        assert resp["alert_time"] == "2026-01-01T00:00:00+00:00"
