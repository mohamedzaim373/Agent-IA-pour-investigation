"""Temps réel : bus d'événements, flux SSE et branchement sur l'audit, la chaîne et les investigations."""

from __future__ import annotations

import asyncio
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from app.auth import TokenStore
from app.live import EventBus, audit_topics, sse_stream


@pytest.fixture()
def client(settings, investigator):
    app = create_app(settings, investigator)
    token = TokenStore(settings.data_dir / "tokens.json").issue("jdupont")
    with TestClient(app) as c:
        c.headers_ = {"Authorization": f"Bearer {token}"}
        c.bus = app.state.bus
        yield c


def collect(bus: EventBus, after: int, *, stop_after: int, max_age_s: float = 3) -> list[tuple[str, dict]]:
    """Lit le flux SSE jusqu'à `stop_after` messages (hors ping)."""
    async def run() -> list[tuple[str, dict]]:
        out: list[tuple[str, dict]] = []

        async def not_disconnected() -> bool:
            return False

        async for chunk in sse_stream(bus, after, is_disconnected=not_disconnected, max_age_s=max_age_s, heartbeat_s=0.2):
            if chunk.startswith(":"):
                continue
            lines = dict(line.split(": ", 1) for line in chunk.strip().splitlines() if ": " in line)
            out.append((lines.get("event", ""), json.loads(lines.get("data", "{}"))))
            if len(out) >= stop_after:
                break
        return out
    return asyncio.run(run())


def test_bus_numbering_and_wait():
    bus = EventBus(size=3)
    for i in range(5):
        bus.publish("alerts", n=i)
    assert bus.seq == 5
    assert [e["n"] for e in bus.since(0)] == [2, 3, 4]  # tampon circulaire
    assert bus.wait(5, timeout=0.05) == []
    bus.publish(["tickets", "incidents"], type="ticket_created")
    assert bus.wait(5, timeout=0.05)[0]["topics"] == ["tickets", "incidents"]


def test_sse_stream_delivers_new_events_in_order():
    bus = EventBus()
    bus.publish("alerts", type="old")
    threading.Timer(0.1, lambda: (bus.publish("pipeline", type="a"), bus.publish("tickets", type="b"))).start()
    msgs = collect(bus, 0, stop_after=3)
    assert msgs[0][0] == "hello" and msgs[0][1]["seq"] == 1
    assert [(e, d["type"]) for e, d in msgs[1:]] == [("change", "a"), ("change", "b")]  # « old » n'est pas rejoué


def test_sse_stream_resumes_after_cursor_and_detects_gap():
    bus = EventBus(size=2)
    for t in ("a", "b", "c", "d"):
        bus.publish("audit", type=t)
    resumed = collect(bus, 3, stop_after=2)  # reprise : seul l'événement 4 manquait
    assert resumed[1][1]["type"] == "d"
    gap = collect(bus, 1, stop_after=1)  # événements perdus : l'interface doit tout relire
    assert gap[0][0] == "resync"


def test_audit_topics_mapping():
    assert set(audit_topics("approval_request", "INV-1")) >= {"audit", "approvals", "investigation"}
    assert "alerts" in audit_topics("alert_received", None)
    assert "tickets" in audit_topics("ticket_status", None)
    assert audit_topics("session_start", None) == ["audit"]


def test_app_publishes_audit_and_runs(client):
    bus = client.bus
    start = bus.seq
    r = client.post("/api/investigations", json={"scenario_id": "S1", "autonomy_level": "N2"}, headers=client.headers_)
    assert r.status_code in (200, 201, 202), r.text
    inv_id = r.json()["investigation_id"]
    for _ in range(200):
        evs = bus.since(start, limit=5000)
        if any(e.get("type") == "run_end" and e.get("investigation_id") == inv_id for e in evs):
            break
        time.sleep(0.1)
    evs = bus.since(start, limit=5000)
    sources = {e.get("source") for e in evs}
    assert {"audit", "run"} <= sources
    assert any("investigation" in e["topics"] and e.get("investigation_id") == inv_id for e in evs)
    assert any(e.get("type") == "run_end" for e in evs)


def test_stream_requires_authentication(client):
    assert client.get("/api/stream").status_code == 401


def test_webhook_alert_is_pushed_to_pipeline_topic(client, settings):
    start = client.bus.seq
    alert = {"timestamp": "2026-10-17T14:05:00.000+0000", "rule": {"id": "5710", "level": 10, "description": "sshd"},
             "agent": {"id": "001", "name": "UBU-SRV01"}, "data": {"srcip": "192.0.2.77", "dstuser": "root"}}
    r = client.post("/api/alerts/wazuh", json=alert, headers={"X-Webhook-Token": settings.webhook_token})
    assert r.status_code in (200, 201, 202), r.text
    evs = client.bus.since(start, limit=5000)
    assert any(e.get("source") == "pipeline" and "incidents" in e["topics"] for e in evs)
    assert any("alerts" in e["topics"] for e in evs)
