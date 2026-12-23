import os

import pytest

from src.response_agent import AlertManager, AlertThrottle, IPBlockManager
from src.threat import ThreatLevel


@pytest.fixture
def blocker(tmp_path, monkeypatch):
    """Writes to a temporary blocklist and never reaches iptables."""
    monkeypatch.delenv("BLOCK_ALLOWLIST", raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    return IPBlockManager(
        dry_run=False, allowlist=["198.51.100.0/24"],
        blocklist_file=str(tmp_path / "blocklist.txt"),
    )


def test_block_and_unblock(blocker):
    assert blocker.block_ip("203.0.113.9").status == "SUCCESS"
    assert blocker.get_blocklist() == ["203.0.113.9"]
    assert blocker.unblock_ip("203.0.113.9").status == "SUCCESS"
    assert blocker.get_blocklist() == []


@pytest.mark.parametrize("target", ["0.0.0.0/0", "example.org", "1.2.3.4; reboot", ""])
def test_only_single_addresses_can_be_blocked(blocker, target):
    assert blocker.block_ip(target).status == "FAILED"
    assert blocker.get_blocklist() == []


@pytest.mark.parametrize("target", ["127.0.0.1", "::1", "224.0.0.1", "198.51.100.20"])
def test_protected_addresses_are_never_blocked(blocker, target):
    assert blocker.block_ip(target).status == "SKIPPED"
    assert blocker.get_blocklist() == []


def test_dry_run_changes_nothing(tmp_path):
    blocker = IPBlockManager(dry_run=True, blocklist_file=str(tmp_path / "blocklist.txt"))
    action = blocker.block_ip("203.0.113.9")
    assert action.status == "SUCCESS"
    assert action.details["dry_run"] is True
    assert blocker.get_blocklist() == []


def test_webhooks_must_use_https():
    with pytest.raises(ValueError, match="https"):
        AlertManager(webhook_urls=["http://example.org/hook"], dry_run=True)


def test_repeat_alerts_wait_but_escalation_does_not():
    now = [0.0]
    throttle = AlertThrottle(cooldown_seconds=300, clock=lambda: now[0])
    args = ("203.0.113.9", "Port Scan")
    assert throttle.check(*args, ThreatLevel.HIGH) == (True, 0)
    assert throttle.check(*args, ThreatLevel.HIGH)[0] is False
    assert throttle.check(*args, ThreatLevel.CRITICAL)[0] is True
    now[0] = 301
    assert throttle.check(*args, ThreatLevel.HIGH)[0] is True
