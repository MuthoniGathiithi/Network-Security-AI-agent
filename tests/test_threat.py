import pytest

from src.threat import ThreatLevel


def test_levels_are_ordered_by_severity_not_alphabet():
    assert ThreatLevel.LOW < ThreatLevel.MEDIUM < ThreatLevel.HIGH < ThreatLevel.CRITICAL
    assert max(ThreatLevel.HIGH, ThreatLevel.CRITICAL) is ThreatLevel.CRITICAL


def test_parse_accepts_any_case_and_uses_default():
    assert ThreatLevel.parse(" critical ") is ThreatLevel.CRITICAL
    assert ThreatLevel.parse("nonsense", default=ThreatLevel.MEDIUM) is ThreatLevel.MEDIUM


def test_parse_rejects_unknown_level():
    with pytest.raises(ValueError, match="Unknown threat level"):
        ThreatLevel.parse("nonsense")
