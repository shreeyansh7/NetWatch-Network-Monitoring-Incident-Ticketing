import pytest
from app.engine import IncidentEngine


def test_down_opens_after_threshold_and_closes_on_recovery():
    e = IncidentEngine(fail_threshold=3)
    assert e.process("a", False, None) == []
    assert e.process("a", False, None) == []
    assert e.process("a", False, None) == [("open", "down", "high")]
    assert e.process("a", False, None) == []          # no duplicate incident
    assert e.process("a", True, 20) == [("close", "down")]


def test_single_failure_does_not_open_incident():
    e = IncidentEngine(fail_threshold=3)
    e.process("a", False, None)
    e.process("a", True, 20)
    assert e.process("a", False, None) == []


def test_degraded_opens_on_sustained_slowness_and_closes():
    e = IncidentEngine(slow_ms=100, slow_threshold=2)
    assert e.process("a", True, 300) == []
    assert e.process("a", True, 300) == [("open", "degraded", "medium")]
    assert e.process("a", True, 20) == [("close", "degraded")]


def test_targets_are_independent():
    e = IncidentEngine(fail_threshold=1)
    assert e.process("a", False, None) == [("open", "down", "high")]
    assert e.process("b", True, 10) == []


def test_restore_open_prevents_duplicates_and_allows_recovery():
    e = IncidentEngine(fail_threshold=3, slow_ms=100, slow_threshold=2)
    e.restore_open("a", "down")
    e.restore_open("b", "degraded")

    assert e.process("a", False, None) == []
    assert e.process("a", True, 20) == [("close", "down")]

    assert e.process("b", True, 300) == []
    assert e.process("b", True, 20) == [("close", "degraded")]


def test_invalid_thresholds_raise():
    with pytest.raises(ValueError):
        IncidentEngine(fail_threshold=0)
    with pytest.raises(ValueError):
        IncidentEngine(slow_threshold=0)
    with pytest.raises(ValueError):
        IncidentEngine(slow_ms=0)
