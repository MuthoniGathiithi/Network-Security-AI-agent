import pytest
from fastapi.testclient import TestClient

from src.api import create_app
from src.config import Settings

KEY = "test-key-" + "x" * 32


@pytest.fixture
def client(make_agent):
    app = create_app(Settings(api_key=KEY), soc=make_agent())
    with TestClient(app, headers={"Authorization": f"Bearer {KEY}"}) as test_client:
        yield test_client


def upload(client, endpoint, path):
    with open(path, "rb") as capture:
        return client.post(f"/api/{endpoint}", files={"file": ("capture.pcap", capture)})


def test_health_is_public(client):
    assert client.get("/health", headers={"Authorization": ""}).json() == {"status": "ok"}


@pytest.mark.parametrize("header", ["", "Bearer wrong", f"Basic {KEY}"])
def test_wrong_key_is_refused(client, header):
    assert client.get("/api/status", headers={"Authorization": header}).status_code == 401


def test_analyze_then_read_detections(client, captures):
    result = upload(client, "analyze", captures["fast_scan"])
    assert result.status_code == 200
    assert result.json()["file"] == "capture.pcap"
    detections = client.get("/api/detections", params={"min_level": "HIGH"}).json()
    assert detections
    assert {d["threat_level"] for d in detections} == {"HIGH"}


def test_train_marks_the_model_as_trained(client, captures):
    assert client.get("/api/status").json()["model"]["trained"] is False
    assert upload(client, "train", captures["benign"]).status_code == 200
    assert client.get("/api/status").json()["model"]["trained"] is True


def test_file_that_is_not_a_capture(client, tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("this is not a capture file, just some text")
    result = upload(client, "analyze", path)
    assert result.status_code == 400
    assert "/tmp" not in result.json()["detail"]


def test_unknown_level_is_refused(client):
    assert client.get("/api/detections", params={"min_level": "HUGE"}).status_code == 422


def test_blocking_in_dry_run_is_recorded_but_not_applied(client):
    result = client.post("/api/blocklist", json={"ip": "203.0.113.9"})
    assert result.json()["details"]["dry_run"] is True
    assert client.get("/api/blocklist").json() == {"ips": [], "dry_run": True}
    assert client.get("/api/responses").json()[0]["action_type"] == "BLOCK_IP"


def test_blocking_a_range_is_refused(client):
    assert client.post("/api/blocklist", json={"ip": "0.0.0.0/0"}).status_code == 400
