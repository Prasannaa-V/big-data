"""
Reliability-focused unit tests for mitigation consumer commit behavior.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from mitigation.mitigation_consumer import MitigationService


class _FakeEngine:
    def __init__(self):
        self.enforcement_mode = "file"
        self.blocklist = {}
        self.rate_limits = {}
        self.stats = {}

    def execute(self, response):
        return {"status": "executed", "actions": response.get("actions", [])}

    def cleanup_expired(self):
        return 0

    def flush(self):
        return None


def _build_service():
    with patch("mitigation.mitigation_consumer.signal.signal", lambda *_args, **_kwargs: None), \
         patch("mitigation.mitigation_consumer.EnforcementEngine", return_value=_FakeEngine()):
        return MitigationService()


def test_commit_on_successful_processing():
    service = _build_service()
    consumer = MagicMock()
    tp = object()
    record = SimpleNamespace(
        value={"src_ip": "10.0.0.1", "attack_type": "dos", "severity": "HIGH"},
        offset=7,
    )

    service._process_records(consumer, tp, [record])

    assert consumer.commit.call_count == 1
    commit_arg = consumer.commit.call_args[0][0]
    assert tp in commit_arg
    assert commit_arg[tp].offset == 8


def test_no_commit_when_processing_fails():
    service = _build_service()
    consumer = MagicMock()
    tp = object()
    record = SimpleNamespace(
        value={"src_ip": "10.0.0.2", "attack_type": "dos", "severity": "HIGH"},
        offset=11,
    )

    with patch.object(service, "_process_mitigation", return_value=False):
        service._process_records(consumer, tp, [record])

    consumer.commit.assert_not_called()


def test_duplicate_records_are_committed_after_skip():
    service = _build_service()
    consumer = MagicMock()
    tp = object()
    msg = {"src_ip": "10.0.0.3", "attack_type": "brute_force", "severity": "HIGH"}

    first = SimpleNamespace(value=msg, offset=20)
    second = SimpleNamespace(value=msg, offset=21)

    service._process_records(consumer, tp, [first, second])

    # First executes and commits, second dedup-skips but still returns handled=True and commits.
    assert consumer.commit.call_count == 2
