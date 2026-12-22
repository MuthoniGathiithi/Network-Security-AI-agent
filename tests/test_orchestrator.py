import json

import pytest

from src.detection_agent import MLDetectionModel

from .conftest import SCANNER


def test_agent_is_in_dry_run_by_default(make_agent):
    assert make_agent().response_agent.dry_run is True


def test_fast_scan_is_detected(make_agent, captures):
    result = make_agent().analyze_pcap(captures["fast_scan"])
    scans = [d for d in result["detections"] if d["attack_type"] == "Port Scan"]
    assert scans
    assert {d["src_ip"] for d in scans} == {SCANNER}
    assert {d["threat_level"] for d in scans} == {"HIGH"}
    assert scans[0]["mitre_techniques"] == ["T1046"]


def test_scan_window_uses_capture_time(make_agent, captures):
    """Probes hours apart are read in moments, but are not a fast scan."""
    result = make_agent().analyze_pcap(captures["slow_probes"])
    assert result["flows_analyzed"] == 40
    assert result["threats_detected"] == 0


def test_captures_do_not_affect_each_other(make_agent, captures):
    agent = make_agent()
    first = agent.analyze_pcap(captures["fast_scan"])
    second = agent.analyze_pcap(captures["fast_scan"])
    assert first["threats_detected"] == second["threats_detected"]


def test_scan_alerts_but_does_not_block(make_agent, captures):
    agent = make_agent()
    result = agent.analyze_pcap(captures["fast_scan"], auto_block_critical=True)
    kinds = {r["action_type"] for r in result["responses"]}
    assert "ALERT" in kinds
    assert "BLOCK_IP" not in kinds


def test_trained_model_accepts_most_normal_traffic(make_agent, captures):
    agent = make_agent()
    agent.train_on_benign_traffic(captures["benign"])
    result = agent.analyze_pcap(captures["benign"])
    assert result["flows_analyzed"] == 150
    assert result["threats_detected"] <= 5


def test_model_survives_save_and_load(make_agent, captures, tmp_path):
    agent = make_agent()
    agent.train_on_benign_traffic(captures["benign"])
    path = tmp_path / "model.joblib"
    agent.save_model(str(path))
    assert make_agent(model_path=str(path)).detection_agent.thresholds == agent.detection_agent.thresholds


def test_model_file_others_can_edit_is_refused(make_agent, captures, tmp_path):
    agent = make_agent()
    agent.train_on_benign_traffic(captures["benign"])
    path = tmp_path / "model.joblib"
    agent.save_model(str(path))
    path.chmod(0o666)
    with pytest.raises(PermissionError):
        MLDetectionModel.load(str(path))


def test_export_is_valid_json(make_agent, captures, tmp_path):
    agent = make_agent()
    agent.analyze_pcap(captures["fast_scan"])
    output = tmp_path / "results.json"
    agent.export_results(str(output))
    assert json.loads(output.read_text())["detections"]
