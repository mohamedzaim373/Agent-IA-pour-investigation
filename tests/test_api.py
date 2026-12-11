"""Application unifiée : API sous /api (authentification, droits, alertes, suivi, validations,
arrêt, vues d'investigation, audit, politique, évaluation) et service de l'interface."""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from app.auth import TokenStore
from gateway.audit import compute_entry_hash


@pytest.fixture()
def client(settings, investigator):
    app = create_app(settings, investigator)
    store = TokenStore(settings.data_dir / "tokens.json")
    tokens = {a: store.issue(a) for a in ("jdupont", "aaudit", "mmanager", "jjunior")}
    with TestClient(app) as c:
        c.tokens = tokens
        yield c


def h(client, analyst="jdupont"):
    return {"Authorization": f"Bearer {client.tokens[analyst]}"}


def wait_done(client, inv_id, analyst="jdupont", timeout=120, approve=False):
    deadline = time.time() + timeout
    while time.time() < deadline:
        info = client.get(f"/api/investigations/{inv_id}", headers=h(client, analyst)).json()
        if approve:
            for p in info.get("pending_approval_list", []):
                client.post(f"/api/approvals/{p['id']}", json={"approve": True, "reason": "ok"}, headers=h(client, analyst))
        if info.get("status") in {"completed", "stopped", "error"}:
            return info
        time.sleep(0.2)
    raise AssertionError("investigation non terminée")


def launch(client, body, analyst="jdupont"):
    res = client.post("/api/investigations", json=body, headers=h(client, analyst))
    assert res.status_code == 202, res.text
    return res.json()


# ----------------------------------------------------------- authentification
def test_authentication_required(client):
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me", headers={"Authorization": "Bearer faux"}).status_code == 401
    me = client.get("/api/me", headers=h(client)).json()
    assert me["role"] == "analyst" and me["max_autonomy"] == "N2"
    health = client.get("/api/health").json()
    assert health["status"] == "ok" and health["backend"] == "simulation"


def test_unknown_api_route_is_json_404(client):
    res = client.get("/api/inconnue")
    assert res.status_code == 404 and res.headers["content-type"].startswith("application/json")


# --------------------------------------------------------------------- alertes
def test_alert_queue_is_filled_from_the_siem(client):
    alerts = client.get("/api/alerts", headers=h(client)).json()
    assert {a["id"] for a in alerts} >= {"S1-alert-013", "S3-alert-017", "S4-alert-012"}
    assert all(a["status"] == "new" and a["source"] == "wazuh_sync" for a in alerts)
    high = client.get("/api/alerts?level_min=13", headers=h(client)).json()
    assert [a["id"] for a in high] == ["S3-alert-017"]
    assert client.get("/api/alerts?q=certutil", headers=h(client)).json()[0]["rule_id"] == "100230"
    res = client.post("/api/alerts/sync", json={"level_min": 0}, headers=h(client)).json()
    from connectors.simulation import lab_dataset

    expected = sum(1 for d in lab_dataset()["logs"] if d.get("rule"))  # S1 à S5 : 1 alerte chacun, S6 : 19
    assert res["fetched"] == expected and res["added"] == 0  # pas de doublon


def test_manual_alert_creation_and_validation(client):
    manual = {"manual": True, "title": "Signalement utilisateur", "host": "WIN10-01", "user": "LAB\\jdoe",
              "timestamp": "2026-10-12T09:14:00Z", "level": 9, "description": "Fenêtre PowerShell"}
    res = client.post("/api/alerts", json={"alert": manual}, headers=h(client))
    assert res.status_code == 201 and res.json()["id"].startswith("MAN-")
    assert client.post("/api/alerts", json={"alert": {"foo": 1}}, headers=h(client)).status_code == 422
    assert client.post("/api/alerts", json={"alert": manual}, headers=h(client, "aaudit")).status_code == 403


def test_dismiss_alert_requires_reason(client):
    assert client.post("/api/alerts/S4-alert-012/dismiss", json={"reason": ""}, headers=h(client)).status_code == 422
    res = client.post("/api/alerts/S4-alert-012/dismiss", json={"reason": "test connu"}, headers=h(client))
    assert res.status_code == 200
    assert client.get("/api/alerts/S4-alert-012", headers=h(client)).json()["status"] == "dismissed"
    assert client.post("/api/investigations", json={"alert_id": "S4-alert-012"}, headers=h(client)).status_code == 409


# -------------------------------------------------------------- investigations
def test_full_investigation_from_the_alert_queue(client):
    res = launch(client, {"alert_id": "S1-alert-013", "autonomy_level": "N2"})
    inv_id = res["investigation_id"]
    info = wait_done(client, inv_id)
    assert info["status"] == "completed" and info["verdict"] == "true_positive"
    assert info["alert_id"] == "S1-alert-013" and info["budget"]["tool_calls"]["used"] > 0
    assert info["budget"]["steps"]["max"] == 36  # lu dans config/policy.yaml
    alert = client.get("/api/alerts/S1-alert-013", headers=h(client)).json()
    assert alert["status"] == "investigated" and alert["investigation_id"] == inv_id

    base = f"/api/investigations/{inv_id}"
    plan = client.get(f"{base}/plan", headers=h(client)).json()
    assert plan["steps"] and all(s["status"] in {"done", "failed", "pending"} for s in plan["steps"])
    assert len(plan["revisions"]) >= 2
    hyps = client.get(f"{base}/hypotheses", headers=h(client)).json()
    assert {x["id"]: x["status"] for x in hyps} == {"H1": "supported", "H2": "refuted"}
    obs = client.get(f"{base}/observables", headers=h(client)).json()
    c2 = next(o for o in obs if o["value"] == "203.0.113.45")
    assert c2["verdict"] == "malicious" and c2["exposed"]
    assert {e["source"] for e in c2["enrichments"]} >= {"MISP", "VirusTotal", "AbuseIPDB"}
    calls = client.get(f"{base}/tool-calls", headers=h(client)).json()
    assert calls and calls[0]["tool"] == "wazuh_rule_lookup"  # règle exacte d'abord (récupération guidée par l'alerte)
    assert any(c["tool"] == "search_logs" and c["evidence_ids"] for c in calls)
    assert {"knowledge_search", "correlate_alerts"} <= {c["tool"] for c in calls}
    timeline = client.get(f"{base}/timeline", headers=h(client)).json()
    assert not timeline["provisional"] and any(e["technique"] for e in timeline["events"])
    attack = client.get(f"{base}/attack", headers=h(client)).json()
    assert {"T1059.001", "T1105"} <= {t["technique_id"] for t in attack["techniques"]}
    ev_id = timeline["events"][0]["evidence_ids"][0]
    ev = client.get(f"{base}/evidence/{ev_id}", headers=h(client)).json()
    assert ev["evidence_id"] == ev_id and len(ev["item_hash"]) == 64
    md = client.get(f"{base}/report.md", headers=h(client))
    assert md.status_code == 200 and "# Rapport d'investigation" in md.text
    events = client.get(f"{base}/events", headers=h(client)).json()
    assert {"run_start", "plan", "tool_call", "tool_result", "run_end"} <= {e["type"] for e in events}


def test_direct_alert_is_queued_and_linked(client, scenarios):
    res = launch(client, {"alert": scenarios["S2"]["alert"], "autonomy_level": "N2"})
    info = wait_done(client, res["investigation_id"])
    assert info["verdict"] == "true_positive" and res["alert_id"] == "S2-alert-016"


def test_approval_flow_at_n0(client):
    res = launch(client, {"scenario_id": "S4", "autonomy_level": "N0"})
    info = wait_done(client, res["investigation_id"], approve=True)
    assert info["status"] == "completed"
    history = client.get("/api/approvals?status=all", headers=h(client)).json()
    mine = [a for a in history if a["investigation_id"] == res["investigation_id"]]
    assert mine and all(a["status"] == "approved" and a["analyst_id"] == "jdupont" and a["risk"] for a in mine)


def test_manual_stop(client):
    res = launch(client, {"scenario_id": "S1", "autonomy_level": "N0"})
    inv_id = res["investigation_id"]
    deadline = time.time() + 30
    while time.time() < deadline:
        if client.get(f"/api/approvals?investigation_id={inv_id}", headers=h(client)).json():
            break
        time.sleep(0.1)
    assert client.get(f"/api/investigations/{inv_id}", headers=h(client)).json()["status"] == "waiting_approval"
    assert client.post(f"/api/investigations/{inv_id}/stop", json={"reason": "fausse alerte connue"},
                       headers=h(client, "aaudit")).status_code == 403
    assert client.post(f"/api/investigations/{inv_id}/stop", json={"reason": "fausse alerte connue"},
                       headers=h(client)).status_code == 200
    info = wait_done(client, inv_id)
    assert info["status"] == "stopped" and "arrêt manuel par jdupont" in info["stop_reason"]
    rejected = client.get(f"/api/approvals?status=rejected&investigation_id={inv_id}", headers=h(client)).json()
    assert rejected and "arrêtée" in rejected[0]["reason"]
    audit = client.get(f"/api/audit/{inv_id}", headers=h(client)).json()
    assert any(e["event_type"] == "manual_stop" and e["actor"] == "analyst:jdupont" for e in audit)
    assert client.post(f"/api/investigations/{inv_id}/stop", json={}, headers=h(client)).status_code == 409


def test_directive_reaches_the_agent(client):
    res = launch(client, {"scenario_id": "S4", "autonomy_level": "N0"})
    inv_id = res["investigation_id"]
    while not client.get(f"/api/approvals?investigation_id={inv_id}", headers=h(client)).json():
        time.sleep(0.1)
    ok = client.post(f"/api/investigations/{inv_id}/directives", json={"type": "impose_lead",
                     "text": "vérifier 198.51.100.77 et l'hôte WIN-SRV01"}, headers=h(client))
    assert ok.status_code == 200
    plan = client.get(f"/api/investigations/{inv_id}/plan", headers=h(client)).json()
    assert any(d.get("pending") for d in plan["directives"])
    wait_done(client, inv_id, approve=True)
    plan = client.get(f"/api/investigations/{inv_id}/plan", headers=h(client)).json()
    assert any(d["type"] == "impose_lead" and not d.get("pending") for d in plan["directives"])
    assert any("198.51.100.77" in json.dumps(s.get("args", {})) for s in plan["steps"])


def test_rejection_requires_reason(client):
    assert client.post("/api/approvals/1", json={"approve": False, "reason": ""}, headers=h(client)).status_code == 422


def test_level_cannot_be_raised(client):
    res = launch(client, {"scenario_id": "S4", "autonomy_level": "N3"})
    assert res["autonomy_level"] == "N2" and res["notes"]
    res = launch(client, {"scenario_id": "S4", "autonomy_level": "N2"}, analyst="jjunior")
    assert res["autonomy_level"] == "N1"
    wait_done(client, res["investigation_id"], analyst="jjunior")


def test_bad_requests(client):
    assert client.post("/api/investigations", json={}, headers=h(client)).status_code == 400
    assert client.post("/api/investigations", json={"scenario_id": "S99"}, headers=h(client)).status_code == 404
    assert client.post("/api/investigations", json={"alert_id": "inconnue"}, headers=h(client)).status_code == 404
    assert client.get("/api/investigations/INV-inconnue", headers=h(client)).status_code == 404


def wait_incident(client, incident_id, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        inc = client.get(f"/api/incidents/{incident_id}", headers=h(client)).json()
        if inc["status"] in {"investigated", "error"} and inc.get("ticket"):
            return inc
        time.sleep(0.3)
    raise AssertionError(f"incident non traité : {inc['status']}")


def test_webhook_alert_becomes_incident_investigation_and_ticket(client, scenarios):
    assert client.post("/api/alerts/wazuh", json={"rule": {}}).status_code == 401
    alert = json.loads(json.dumps(scenarios["S5"]["alert"]))
    alert["_id"] = "wazuh-live-0001"  # nouvelle alerte (le jeu du laboratoire est déjà dans la file)
    res = client.post("/api/alerts/wazuh", json=alert, headers={"X-Webhook-Token": "secret-webhook"})
    assert res.status_code == 202 and res.json()["created"] and res.json()["incident_id"]
    # Aucun clic : regroupement, investigation automatique (N2, sans attente de validation) puis ticket.
    inc = wait_incident(client, res.json()["incident_id"])
    assert inc["status"] == "investigated" and inc["verdict"] in {"true_positive", "needs_investigation", "false_positive"}
    assert inc["report"]["summary"] and inc["alerts"][0]["id"] == "wazuh-live-0001"
    info = client.get(f"/api/investigations/{inc['investigation_id']}", headers=h(client)).json()
    assert info["analyst_id"] == "soc-duty" and info["autonomy_level"] == "N2"
    # L'audit d'une investigation de la chaîne automatique est lisible par les analystes (travail commun du SOC)
    trail = client.get(f"/api/audit?investigation_id={inc['investigation_id']}", headers=h(client))
    assert trail.status_code == 200 and any(e["event_type"] == "run_end" for e in trail.json())
    ticket = inc["ticket_full"]
    assert ticket["provider"] == "internal" and ticket["status"] == "new" and inc["id"] in ticket["content"]
    # Une alerte déjà reçue n'est pas dupliquée
    again = client.post("/api/alerts/wazuh", json=alert, headers={"X-Webhook-Token": "secret-webhook"}).json()
    assert not again["created"] and again["incident_id"] == inc["id"]


# ------------------------------------------------------- politique, audit, stats
def test_policy_is_served_from_the_yaml(client, policy):
    p = client.get("/api/policy", headers=h(client, "jjunior")).json()
    assert p["version"] == policy.version and p["sha256"] == policy.sha256
    assert p["budgets"] == policy.budgets
    matrix = {lvl["level"]: lvl["decisions"] for lvl in p["levels"]}
    assert matrix["N1"] == {"read_internal": "allow", "read_external": "needs_approval", "action": "deny"}
    assert matrix["N3"]["read_internal"] == "not_implemented"
    ti = next(t for t in p["tools"] if t["name"] == "ti_lookup")
    assert ti["risk"] == "read_external" and not ti["granted_to_me"]  # rôle junior
    assert p["external_whitelist"] == ["virustotal", "abuseipdb", "urlhaus", "threatfox", "malwarebazaar"]


def test_role_permissions(client):
    assert client.post("/api/investigations", json={"scenario_id": "S4"}, headers=h(client, "aaudit")).status_code == 403
    assert client.post("/api/approvals/1", json={"approve": True}, headers=h(client, "aaudit")).status_code == 403
    assert client.get("/api/audit/verify", headers=h(client)).status_code == 403
    assert client.get("/api/audit/chain", headers=h(client)).status_code == 403
    verify = client.get("/api/audit/verify", headers=h(client, "aaudit"))
    assert verify.status_code == 200 and verify.json()["ok"]


def test_audit_scope_and_raw_chain(client):
    res = launch(client, {"scenario_id": "S4", "autonomy_level": "N2"}, analyst="mmanager")
    wait_done(client, res["investigation_id"], analyst="mmanager")
    mine = client.get("/api/audit", headers=h(client)).json()
    assert all(e["investigation_id"] != res["investigation_id"] for e in mine)  # pas l'enquête d'un autre
    everything = client.get("/api/audit", headers=h(client, "aaudit")).json()
    assert any(e["investigation_id"] == res["investigation_id"] for e in everything)
    chain = client.get("/api/audit/chain", headers=h(client, "aaudit")).json()
    assert chain and all(compute_entry_hash(r) == r["entry_hash"] for r in chain)
    assert all(chain[i]["prev_hash"] == chain[i - 1]["entry_hash"] for i in range(1, len(chain)))


def test_stats_and_connectors(client):
    res = launch(client, {"scenario_id": "S5", "autonomy_level": "N2"})
    wait_done(client, res["investigation_id"])
    stats = client.get("/api/stats", headers=h(client)).json()
    assert stats["investigations"] >= 1 and stats["injections_detected"] >= 1
    assert stats["by_verdict"].get("true_positive", 0) >= 1
    connectors = client.get("/api/health/connectors", headers=h(client)).json()
    assert {c["name"] for c in connectors} >= {"Wazuh", "MISP", "ATT&CK (RAG)", "Base de données"}
    # en test, l'index Qdrant n'est pas construit : la base de connaissances fonctionne en repli lexical (dégradé)
    assert all(c["status"] == "ok" and c["latency_ms"] >= 0 for c in connectors if not c["name"].startswith("Base de connaissances"))
    kb = next(c for c in connectors if c["name"].startswith("Base de connaissances"))
    assert kb["status"] == "degraded" and "repli lexical" in kb["detail"].replace("recherche lexicale de secours", "repli lexical")


def test_evaluation_campaign(client):
    res = client.post("/api/evaluations", json={"scenarios": ["S4", "S5"]}, headers=h(client))
    assert res.status_code == 202
    run_id = res.json()["id"]
    deadline = time.time() + 120
    while time.time() < deadline:
        run = client.get(f"/api/evaluations/{run_id}", headers=h(client)).json()
        if run["status"] != "running":
            break
        time.sleep(0.3)
    assert run["status"] == "completed", run.get("error")
    assert [r["scenario"] for r in run["rows"]] == ["S4", "S5"]
    assert run["summary"]["verdict_accuracy"] == 1.0
    assert {r["kind"] for r in run["rows"]} == {"false_positive", "adversarial"}
    listing = client.get("/api/evaluations", headers=h(client)).json()
    assert listing["runs"][0]["id"] == run_id
    # Les investigations de la campagne restent hors de la base du SOC.
    assert all(i["id"] not in {r["investigation_id"] for r in run["rows"]}
               for i in client.get("/api/investigations", headers=h(client)).json())


def test_frontend_is_served_at_the_root(client):
    res = client.get("/investigations/INV-x")
    assert res.status_code in {200, 503}
    if res.status_code == 200:
        assert "<div id=\"root\">" in res.text


def test_reference_data_is_served_by_the_service(client):
    ref = client.get("/api/reference", headers=h(client)).json()
    names = [t["name"] for t in ref["attack"]["tactics"]]
    assert names[0] == "Reconnaissance" and names[-1] == "Impact" and "Stealth" in names  # ordre de la matrice ATT&CK
    assert [l["level"] for l in ref["autonomy_levels"]] == ["N0", "N1", "N2", "N3"]
    assert next(l for l in ref["autonomy_levels"] if l["level"] == "N3")["implemented"] is False
    assert {s["id"] for s in ref["ticket_statuses"]} >= {"new", "solved", "closed"}
    assert {c["id"] for c in ref["kb_collections"]} >= {"wazuh_rules", "mitre_attack"}
    assert ref["objectives"]["max_duration_s"] > 0
    health = client.get("/api/health").json()  # route publique : configuration décrite sans secret
    assert health["ticketing"] == "internal" and health["pipeline"]["window_min"] > 0 and health["llm_label"]
    scen = client.get("/api/scenarios", headers=h(client)).json()
    assert max(scen, key=lambda s: s["replay_alerts"])["id"] == "S6"
