"""Chaîne automatique : alertes -> incidents corrélés -> investigation -> ticket (interne et GLPI)."""

from __future__ import annotations

import json
import time
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from app.auth import TokenStore
from app.ticketing import GLPIProvider, TicketService, build_ticket, priority_of
from connectors.simulation import load_scenario


def _client(settings, investigator):
    app = create_app(settings, investigator)
    store = TokenStore(settings.data_dir / "tokens.json")
    tokens = {a: store.issue(a) for a in ("jdupont", "aaudit", "mmanager")}
    c = TestClient(app)
    c.tokens = tokens
    return c


def h(c, who="jdupont"):
    return {"Authorization": f"Bearer {c.tokens[who]}", "X-SOC-Client": "1"}


@pytest.fixture()
def client(settings, investigator):
    with _client(settings, investigator) as c:
        yield c


def wait_for(fn, timeout=120, every=0.3):
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = fn()
        if out:
            return out
        time.sleep(every)
    raise AssertionError("délai dépassé")


def alerts_of(sid, suffix):
    docs = [json.loads(json.dumps(d)) for d in load_scenario(sid)["logs"] if (d.get("_source", d)).get("rule")]
    docs.sort(key=lambda d: (d.get("_source", d))["timestamp"])
    for d in docs:
        d["_id"] = f"{d.get('_id')}-{suffix}"
    return docs


def done(c, n=1):
    incs = c.get("/api/incidents", headers=h(c)).json()
    return incs if len(incs) >= n and all(i["status"] in {"investigated", "error"} and i["ticket"] for i in incs) else None


def test_correlated_alerts_form_one_incident_investigated_with_a_ticket(client):
    for d in alerts_of("S6", "a"):
        assert client.post("/api/alerts/wazuh", json=d, headers={"X-Webhook-Token": "secret-webhook"}).status_code == 202
    incs = wait_for(lambda: done(client))
    assert len(incs) == 1
    inc = client.get(f"/api/incidents/{incs[0]['id']}", headers=h(client)).json()
    # Les 19 alertes du scénario (force brute, connexion, commandes) partagent l'hôte et l'IP de l'attaquant
    assert inc["alert_count"] == len(inc["alerts"]) == 19
    assert inc["pattern"] == "ssh_bruteforce_compromise" and "Force brute SSH" in inc["title"]
    assert "192.0.2.77" in inc["entities"]["ips"] and "UBU-SRV01" in inc["entities"]["hosts"]
    assert inc["verdict"] == "true_positive" and inc["risk_score"] >= 80
    # L'agent a reçu le contexte de l'incident entier
    stored = client.get(f"/api/investigations/{inc['investigation_id']}", headers=h(client)).json()
    assert stored["alert"]["incident"]["id"] == inc["id"] and stored["alert"]["incident"]["alert_count"] == 19
    t = inc["ticket_full"]
    assert t["priority"] >= 5 and "Vrai positif" in t["title"] and "UBU-SRV01" in t["title"]
    assert "192.0.2.77" in t["content"] and "Actions recommandées" in t["content"]
    tickets = client.get("/api/tickets", headers=h(client)).json()
    assert tickets[0]["incident"]["id"] == inc["id"] and "content" not in tickets[0]
    kinds = [e["type"] for e in client.get("/api/pipeline/events", headers=h(client)).json()]
    for k in ("alert", "incident_opened", "alert_correlated", "investigation_started", "investigation_finished", "ticket"):
        assert k in kinds
    audit = {e.event_type for e in client.app.state.investigator.audit.entries()}
    assert {"incident_opened", "incident_investigation", "ticket"} <= audit


def test_low_level_alert_alone_does_not_open_an_incident(client):
    noise = alerts_of("S6", "n")[0]
    src = noise.get("_source", noise)
    src["rule"]["level"] = 3
    src["agent"]["name"] = "SRV-CALME"
    res = client.post("/api/alerts/wazuh", json=noise, headers={"X-Webhook-Token": "secret-webhook"}).json()
    assert res["created"] and res["incident_id"] is None
    assert client.get("/api/incidents", headers=h(client)).json() == []


def test_replay_separates_scenarios_and_new_alerts_update_the_ticket(client):
    r = client.post("/api/pipeline/replay", json={"scenario_id": "S2", "speed": 0}, headers=h(client))
    assert r.status_code == 202
    incs = wait_for(lambda: done(client))
    first = incs[0]
    assert first["batch"].startswith("replay-S2")
    # Nouvelle alerte grave sur le même hôte, dans la fenêtre : l'incident est rouvert et réinvestigué,
    # le ticket reçoit un suivi au lieu d'un doublon
    pipe = client.app.state.pipeline
    extra = alerts_of("S2", "x")[-1]
    extra["_id"] = "late-alert"
    pipe.ingest(extra, source="replay", scenario_id="S2", batch=first["batch"])
    wait_for(lambda: (lambda i: i if i["status"] == "investigated" and len(i["history"]) == 2
                      and i["ticket_full"]["followups"] else None)(
        client.get(f"/api/incidents/{first['id']}", headers=h(client)).json()))
    inc = client.get(f"/api/incidents/{first['id']}", headers=h(client)).json()
    assert inc["alert_count"] == first["alert_count"] + 1
    assert "Mise à jour automatique" in inc["ticket_full"]["followups"][-1]["content"]
    assert len(client.get("/api/tickets", headers=h(client)).json()) == 1


def test_analyst_actions_on_incidents_and_tickets(client):
    client.post("/api/pipeline/replay", json={"scenario_id": "S5", "speed": 0}, headers=h(client))
    inc = wait_for(lambda: done(client))[0]
    tid = inc["ticket"]["id"]
    assert client.post("/api/pipeline/replay", json={"scenario_id": "S5"}, headers=h(client, "aaudit")).status_code == 403
    note = client.post(f"/api/tickets/{tid}/notes", json={"text": "Vérifié avec l'équipe IT"}, headers=h(client)).json()
    assert note["followups"][-1]["author"] == "jdupont"
    st = client.post(f"/api/tickets/{tid}/status", json={"status": "solved"}, headers=h(client)).json()
    assert st["status"] == "solved" and st["status_label"] == "Résolu"
    closed = client.post(f"/api/incidents/{inc['id']}/close", json={"reason": "faux positif confirmé"}, headers=h(client))
    assert closed.status_code == 200 and closed.json()["status"] == "closed"
    state = client.get("/api/pipeline", headers=h(client)).json()
    assert state["config"]["autonomy"] == "N2" and state["incidents"]["by_status"]["closed"] == 1
    assert client.post(f"/api/incidents/{inc['id']}/investigate", headers=h(client)).status_code == 202


# --------------------------------------------------------------------- GLPI
class FakeResp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.content = b"" if body is None else json.dumps(body).encode()
        self.text = self.content.decode()

    def json(self):
        return self._body


class FakeGLPI:
    """API REST de GLPI (apirest.php) : sessions, tickets, suivis, statut."""

    def __init__(self, down=False):
        self.down = down
        self.tickets = {}
        self.followups = []
        self.sessions = set()
        self.log = []

    def request(self, method, url, headers=None, json=None, timeout=None, verify=None):
        import requests

        path = url.split("/apirest.php/", 1)[1]
        self.log.append((method, path, dict(headers or {})))
        if self.down:
            raise requests.ConnectionError("GLPI hors ligne")
        if path == "initSession":
            if headers.get("Authorization") != "user_token UT" or headers.get("App-Token") != "AT":
                return FakeResp(401, ["ERROR_GLPI_LOGIN_USER_TOKEN", "invalide"])
            self.sessions.add("sess-1")
            return FakeResp(200, {"session_token": "sess-1"})
        if headers.get("Session-Token") not in self.sessions:
            return FakeResp(401, ["ERROR_SESSION_TOKEN_INVALID", ""])
        if path == "killSession":
            self.sessions.discard("sess-1")
            return FakeResp(200, None)
        if path == "Ticket" and method == "POST":
            tid = len(self.tickets) + 1
            self.tickets[tid] = dict(json["input"], id=tid)
            return FakeResp(201, {"id": tid, "message": ""})
        if path.endswith("/ITILFollowup"):
            self.followups.append(json["input"])
            return FakeResp(201, {"id": len(self.followups)})
        if path.startswith("Ticket/") and method == "GET":
            return FakeResp(200, self.tickets[int(path.split("/")[1])])
        if path == "getFullSession":
            return FakeResp(200, {"session": {"glpiname": "soc-bot", "glpiactive_entity_name": "Racine"}})
        return FakeResp(404, ["ERROR_ITEM_NOT_FOUND", ""])


def _glpi(fake, **kw):
    return GLPIProvider("http://glpi.lab/glpi/apirest.php", "AT", "UT", session=fake, category_id=7, entity_id=0, **kw)


INCIDENT = {"id": "INC-T-1", "title": "Force brute SSH", "alert_count": 3, "max_level": 10, "first_seen": "a",
            "last_seen": "b", "entities": {"hosts": ["UBU-SRV01"], "ips": ["192.0.2.77"], "users": ["deploy"]}}
REPORT = {"verdict": "true_positive", "severity": "high", "confidence": 0.8, "summary": "<script>x</script> résumé",
          "risk": {"score": 90, "level": "critical", "factors": ["compte compromis"]},
          "recommendations": ["Réinitialiser le mot de passe de deploy"],
          "techniques": [{"technique_id": "T1110", "name": "Brute Force", "tactics": ["credential-access"]}]}


def test_glpi_ticket_creation_followups_and_status_sync(tmp_path):
    fake = FakeGLPI()
    svc = TicketService(f"sqlite:///{tmp_path / 't.db'}", _glpi(fake))
    t = svc.open_or_update(INCIDENT, REPORT, [{"timestamp": "t", "rule_id": "5763", "level": 10, "host": "UBU-SRV01",
                                               "description": "sshd brute force"}], "http://soc.lab:8000")
    assert t["sync_state"] == "synced" and t["external_id"] == "1"
    assert t["url"] == "http://glpi.lab/glpi/front/ticket.form.php?id=1"
    created = fake.tickets[1]
    assert created["type"] == 1 and created["itilcategories_id"] == 7 and created["priority"] == 5
    assert "&lt;script&gt;" in created["content"] and "<script>" not in created["content"]  # contenu échappé
    assert "http://soc.lab:8000/incidents/INC-T-1" in created["content"]
    assert not fake.sessions  # session GLPI fermée après chaque échange
    svc.open_or_update(INCIDENT, REPORT, [], "http://soc.lab:8000", new_alerts=2)
    assert fake.followups[-1]["items_id"] == 1 and "2 nouvelle(s) alerte(s)" in fake.followups[-1]["content"]
    svc.add_note(t["id"], "jdupont", "Pris en charge")
    assert "Pris en charge" in fake.followups[-1]["content"]
    fake.tickets[1]["status"] = 2  # un technicien prend le ticket dans GLPI
    assert svc.sync_pending() == 1 and svc.get(t["id"])["status"] == "assigned"


def test_glpi_down_keeps_ticket_locally_and_retries(tmp_path):
    fake = FakeGLPI(down=True)
    svc = TicketService(f"sqlite:///{tmp_path / 't.db'}", _glpi(fake))
    t = svc.open_or_update(INCIDENT, REPORT, [], "http://soc")
    assert t["sync_state"] == "error" and "hors ligne" in t["sync_error"] and t["external_id"] is None
    fake.down = False
    svc.sync_pending()
    t = svc.get(t["id"])
    assert t["sync_state"] == "synced" and t["external_id"] == "1"


def test_glpi_bad_tokens_are_reported():
    fake = FakeGLPI()
    p = GLPIProvider("http://glpi.lab/glpi", "AT", "mauvais", session=fake)
    with pytest.raises(Exception, match="HTTP 401"):
        p.create("t", "c", 3)
    assert _glpi(fake).ping()["user"] == "soc-bot"


def test_priority_mapping():
    assert priority_of("critical", "true_positive", 95) == 6
    assert priority_of("high", "true_positive", 50) == 4
    assert priority_of("critical", "false_positive", 90) == 2
    assert priority_of(None, None) == 3
    assert build_ticket(INCIDENT, None, [], "http://x")["title"].startswith("[SOC][À qualifier]")


def test_glpi_misconfiguration_falls_back_to_local_tickets(settings, investigator):
    app = create_app(replace(settings, ticketing="glpi", glpi_url=""), investigator)
    assert app.state.tickets.provider_name == "internal" and "GLPI_URL" in app.state.ticketing_error
