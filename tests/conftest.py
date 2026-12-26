"""Shared fixtures: small captures built with scapy, so no real traffic is stored."""

import random

import pytest
from scapy.all import IP, TCP, Raw, wrpcap

from src.orchestrator import SOCAgent

SCANNER = "203.0.113.9"
VICTIM = "10.0.0.7"
START = 1_700_000_000.0


def conversation(src, dst, sport, dport, messages, start, rng):
    """A normal TCP connection: handshake, some messages, clean close."""
    packets, now = [], start

    def add(from_client, flags, size=0):
        nonlocal now
        now += rng.uniform(0.01, 0.1)
        if from_client:
            packet = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
        else:
            packet = IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags=flags)
        if size:
            packet = packet / Raw(b"x" * size)
        packet.time = now
        packets.append(packet)

    add(True, "S"), add(False, "SA"), add(True, "A")
    for _ in range(messages):
        add(True, "PA", rng.randint(50, 400))
        add(False, "PA", rng.randint(100, 1200))
    add(True, "FA"), add(False, "FA")
    return packets


def refused_probes(count, seconds_apart, start=START):
    """One source trying `count` ports; the victim refuses each one."""
    packets = []
    for i in range(count):
        syn = IP(src=SCANNER, dst=VICTIM) / TCP(sport=50_000 + i, dport=20 + i, flags="S")
        rst = IP(src=VICTIM, dst=SCANNER) / TCP(sport=20 + i, dport=50_000 + i, flags="RA")
        syn.time = start + i * seconds_apart
        rst.time = syn.time + 0.01
        packets += [syn, rst]
    return packets


def write(path, packets):
    wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
    return str(path)


@pytest.fixture(scope="session")
def captures(tmp_path_factory):
    """Paths of the test captures, by name."""
    folder = tmp_path_factory.mktemp("captures")
    rng = random.Random(1)
    benign = []
    for i in range(150):
        benign += conversation(
            f"10.0.0.{rng.randint(2, 30)}", f"93.184.216.{rng.randint(1, 20)}",
            20_000 + i, rng.choice([80, 443]), rng.randint(2, 10), START + i * 0.5, rng,
        )
    return {
        "benign": write(folder / "benign.pcap", benign),
        "fast_scan": write(folder / "fast.pcap", refused_probes(40, seconds_apart=0.05)),
        # 40 ports over almost 7 hours: never 15 within one minute
        "slow_probes": write(folder / "slow.pcap", refused_probes(40, seconds_apart=600)),
    }


@pytest.fixture
def make_agent(tmp_path, monkeypatch):
    """Build agents that can't touch the real blocklist, webhooks or allowlist."""
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BLOCK_ALLOWLIST", raising=False)

    def build(**options):
        options.setdefault("blocklist_file", str(tmp_path / "blocklist.txt"))
        return SOCAgent(**options)

    return build
