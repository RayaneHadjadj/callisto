"""Tests du tableau de bord : endpoints REST + flux WebSocket (rejeu + direct)."""
from starlette.testclient import TestClient

from callisto.core.events import Event, EventBus
from callisto.dashboard.app import create_app


def _client():
    bus = EventBus()
    app = create_app(bus, state_provider=lambda: {
        "mission_id": "t", "summary": {"hosts": 2, "services": 5},
        "budget": {"spent": 1234}})
    return bus, TestClient(app)


def test_index_and_state():
    bus, c = _client()
    assert "Callisto" in c.get("/").text
    st = c.get("/api/state").json()
    assert st["summary"]["services"] == 5
    assert st["budget"]["spent"] == 1234


def test_events_history():
    bus, c = _client()
    bus.emit(Event(mission_id="t", kind="phase.enter", message="scan", phase="scan"))
    evs = c.get("/api/events").json()["events"]
    assert evs and evs[-1]["kind"] == "phase.enter"


def test_websocket_replay_and_live():
    bus, c = _client()
    bus.emit(Event(mission_id="t", kind="finding.new", message="cve",
                   data={"finding_id": 1, "severity": "high"}))
    with c.websocket_connect("/ws") as ws:
        first = ws.receive_json()               # rejeu de l'historique
        assert first["kind"] == "finding.new"
        bus.emit(Event(mission_id="t", kind="mission.end", message="fin"))
        live = ws.receive_json()                # push en direct
        assert live["kind"] == "mission.end"
