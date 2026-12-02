"""Corrélation d'alertes, TI structurée (KEV, NVD, abuse.ch), outils de connaissance de l'agent, API et
convertisseurs de jeux d'évaluation."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from agent.correlation import AlertCorrelator, correlation_items
from agent.report_models import InvestigationReport, Reference
from agent.validator import enforce_grounding, validate_report
from connectors.simulation import SimulationBackend, lab_dataset
from connectors.threat_intel import (ThreatIntelService, normalize_malwarebazaar, normalize_threatfox,
                                     normalize_urlhaus)
from connectors.vuln_intel import VulnIntel, priority
from connectors.wazuh import normalize_event
from gateway.approval import AutoApprover
from gateway.tool_schemas import CorrelateAlertsArgs, TiLookupArgs

from tests.test_api import client, h  # noqa: F401  (fixture et utilitaire partagés)

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "datasets"


# ------------------------------------------------------------------ corrélation
@pytest.fixture(scope="module")
def lab():
    return SimulationBackend(lab_dataset())


def _corr(backend, scenario, rag=None):
    seed = normalize_event(scenario["alert"])
    f = seed["fields"]
    args = CorrelateAlertsArgs(around=seed["timestamp"], host=seed["host"],
                               src_ip=f.get("source_ip") if f.get("source_ip", "").startswith("192.0.2") else None)
    tactics = (lambda t: (rag.get_technique(t) or {}).get("tactics", [])) if rag else None
    return AlertCorrelator(backend.search_logs, tactics).correlate(args, seed)


def test_s6_bruteforce_login_execution_is_correlated_and_verified(lab, scenarios, rag):
    res = _corr(lab, scenarios["S6"], rag)
    assert res["best_pattern"] == "ssh_bruteforce_compromise" and res["verified"] and res["score"] >= 80
    steps = {p["name"]: p for p in next(p for p in res["patterns"] if p["id"] == res["best_pattern"])["steps"]}
    assert set(steps) == {"brute_force", "successful_login", "post_auth_activity"}
    assert {"100240", "100241", "100242"} <= set(steps["post_auth_activity"]["rules"])
    checks = {c["check"]: c for c in res["verification"]}
    assert all(c["status"] == "confirmed" for c in checks.values())
    assert "deploy" in checks["successful_login"]["detail"] and "uid 1001" in checks["post_auth_activity"]["detail"]
    assert "admin" not in checks["successful_login"]["detail"]  # connexion légitime par clé depuis le poste d'admin
    assert "ne prouve pas" in res["caveat"] and "à confirmer" in res["conclusion"]
    truth = scenarios["S6"]["ground_truth"]["correlation"]
    assert set(truth["alerts"]) <= {a["raw_ref"] for a in res["alerts"]}
    items = correlation_items(res)
    assert items[0]["event_type"] == "alert_correlation" and sum(1 for i in items if i["event_type"] == "correlation_check") == 4


def test_correlation_is_not_verified_without_raw_events(scenarios):
    sc = copy.deepcopy(scenarios["S6"])
    # les événements bruts de la connexion réussie ont disparu des archives (rotation, perte de collecte)
    sc["logs"] = [d for d in sc["logs"] if d.get("rule") or "Accepted password" not in d.get("full_log", "")]
    res = _corr(SimulationBackend(sc), sc)
    checks = {c["check"]: c["status"] for c in res["verification"]}
    assert checks["successful_login"] == "not_found" and not res["verified"]
    assert "non établie" in res["conclusion"]


def test_single_alert_is_not_a_multi_stage_sequence(lab, scenarios, rag):
    res = _corr(lab, scenarios["S2"], rag)
    assert res["best_pattern"] != "multi_stage_host" and res["score"] < 35
    fp = _corr(lab, scenarios["S4"], rag)
    assert fp["best_pattern"] not in {"ssh_bruteforce_compromise", "bruteforce_compromise"}


# ------------------------------------------------------------------ TI structurée
@pytest.fixture()
def vuln(db_url):
    return VulnIntel(db_url, online=False)


def test_kev_and_nvd_lookups(vuln):
    r = vuln.lookup("cve-2021-4034")
    assert r["in_kev"] and r["kev"]["product"].lower().startswith("polkit") and r["nvd"]["cvss"]["score"] == 7.8
    assert r["priority"] == "critical" and "rançongiciels" in r["summary"]
    unknown = vuln.lookup("CVE-2023-38408")  # absente de KEV et de l'instantané ; pas de réseau en test
    assert not unknown["in_kev"] and unknown["nvd"] is None and unknown["priority"] == "unknown"
    st = vuln.stats()
    assert st["kev"]["count"] > 1500 and st["nvd"]["count"] == st["kev"]["count"]
    assert priority(None, 9.8)[0] == "high" and priority({"ransomware": "Unknown"}, 5.0)[0] == "high"


def test_host_vulnerabilities_are_prioritized_with_kev(vuln, lab):
    from gateway.tool_schemas import HostVulnerabilitiesArgs

    vulns = lab.host_vulnerabilities(HostVulnerabilitiesArgs(host="UBU-SRV01"))
    enriched = vuln.enrich_vulnerabilities(vulns)
    assert [v["cve"] for v in enriched][:1] == ["CVE-2021-4034"] and enriched[0]["in_kev"]
    assert {v["cve"] for v in enriched if v["in_kev"]} == {"CVE-2021-4034", "CVE-2021-3156", "CVE-2023-4911"}
    assert not lab.host_vulnerabilities(HostVulnerabilitiesArgs(host="WIN10-01"))


def test_abusech_normalizers_and_provider_support():
    url = normalize_urlhaus("http://x/a.sh", "url", {"query_status": "ok", "threat": "malware_download", "url_status": "online",
                                                     "tags": ["mirai"]})
    assert url["verdict"] == "malicious" and "en ligne" in url["summary"]
    assert normalize_urlhaus("1.2.3.4", "ip", {"query_status": "no_results"})["found"] is False
    tf = normalize_threatfox("1.2.3.4", "ip", {"query_status": "ok", "data": [{"confidence_level": 90, "malware_printable": "Cobalt Strike",
                                                                               "threat_type": "botnet_cc"}]})
    assert tf["verdict"] == "malicious" and tf["score"] == 90
    mb = normalize_malwarebazaar("ab" * 32, "sha256", {"query_status": "ok", "data": [{"signature": "AgentTesla", "file_type": "exe"}]})
    assert mb["verdict"] == "malicious" and "AgentTesla" in mb["summary"]
    svc = ThreatIntelService(virustotal=None, abuseipdb=None)
    assert not svc.supports("malwarebazaar", "ip") and svc.supports("urlhaus", "domain")
    with pytest.raises(Exception):
        svc.lookup(TiLookupArgs(value="example.org", type="domain", providers=["urlhaus"]))  # clé abuse.ch absente


# ------------------------------------------------------------------ agent : S6 de bout en bout
def test_s6_investigation_uses_knowledge_ti_and_correlation(investigator, scenarios):
    outcome = investigator.investigate(scenarios["S6"]["alert"], analyst_id="jdupont", autonomy_level="N2",
                                       approver=AutoApprover(True, "jdupont", "test"), scenario=scenarios["S6"])
    r = outcome.report
    assert outcome.status == "completed" and r["verdict"] == "true_positive" and r["severity"] == "critical"
    assert {"T1110.001", "T1105", "T1053.003"} <= {t["technique_id"] for t in r["techniques"]}
    assert r["impacted_scope"]["users"] == ["deploy"]
    assert r["correlation"]["verified"] and r["correlation"]["pattern"] == "ssh_bruteforce_compromise"
    assert {"CVE-2021-4034"} <= {v["cve"] for v in r["vulnerabilities"] if v["in_kev"]}
    assert any("CVE-2021-4034" in e["description"] and e["kind"] == "inferred" for e in r["timeline"])
    roles = {ref["role"] for ref in r["references"]}
    assert {"règle Wazuh", "procédure"} <= roles and r["references"][0]["doc_id"] == "wazuh:rule:5763"
    assert r["investigation_steps"] and r["risk"]["score"] >= 85
    assert outcome.validation["final"]["ok"] and outcome.validation["final"]["grounding_ratio"] == 1.0
    calls = outcome.usage["calls_by_tool"]
    assert {"wazuh_rule_lookup", "knowledge_search", "correlate_alerts", "host_vulnerabilities", "cve_lookup"} <= set(calls)
    assert outcome.audit["ok"]
    assert "## Corrélation d'alertes" in outcome.markdown and "## Références" in outcome.markdown


def test_validator_rejects_references_not_returned_by_the_knowledge_base(investigator, scenarios):
    outcome = investigator.investigate(scenarios["S6"]["alert"], analyst_id="jdupont", autonomy_level="N2",
                                       approver=AutoApprover(True, "jdupont", "test"), scenario=scenarios["S6"])
    evidence = {e.evidence_id: e for e in investigator.store.list(outcome.investigation_id)}
    report = InvestigationReport(**outcome.report)
    first_ev = next(iter(evidence))
    report.references.append(Reference(doc_id="sigma:invented", title="Règle inventée", evidence_id=first_ev))
    res = validate_report(report, evidence, investigator.rag, set())
    assert any("sigma:invented" in str(i) for i in res.errors)
    fixed, changes = enforce_grounding(report, evidence, investigator.rag, set())
    assert all(ref.doc_id != "sigma:invented" for ref in fixed.references) and any("sigma:invented" in c for c in changes)


# ------------------------------------------------------------------ API
def test_kb_ti_and_correlation_routes(client, scenarios):  # noqa: F811
    stats = client.get("/api/kb/stats", headers=h(client)).json()
    assert stats["status"] == "missing" and stats["collections"]["wazuh_rules"]["documents"] > 5000
    assert stats["ti"]["kev"]["count"] > 1500 and stats["sources"]["wazuh"]["version"] == "4.14.9"
    res = client.get("/api/kb/search", params={"q": "sshd brute force", "collections": "wazuh_rules", "k": 5}, headers=h(client)).json()
    assert res["hits"] and res["trace"]["mode"] == "lexical-fallback"
    assert client.get("/api/kb/search", params={"q": "x y", "collections": "nope"}, headers=h(client)).status_code == 422
    doc = client.get("/api/kb/documents/wazuh:rule:5712", headers=h(client)).json()
    assert doc["content"].startswith('<rule id="5712"') and doc["content_format"] == "xml"
    rule = client.get("/api/kb/wazuh-rules/5763", headers=h(client)).json()
    assert rule["frequency"] == 8 and rule["parents"][0]["rule_id"] == "5760"
    seed_id = scenarios["S6"]["alert"]["_id"]
    ctx = client.post("/api/kb/alert-context", json={"alert_id": seed_id}, headers=h(client)).json()
    assert ctx["rule"]["rule_id"] == "5763" and ctx["alert_id"] == seed_id
    cve = client.get("/api/ti/cve/CVE-2021-4034", headers=h(client)).json()
    assert cve["in_kev"] and cve["priority"] == "critical"
    vulns = client.get("/api/hosts/UBU-SRV01/vulnerabilities", headers=h(client)).json()
    assert vulns["in_kev"] == 3
    corr = client.post("/api/correlations", json={"alert_id": seed_id}, headers=h(client))
    assert corr.status_code == 201 and corr.json()["verified"]
    listed = client.get("/api/correlations", headers=h(client)).json()
    assert listed[0]["id"] == corr.json()["id"] and listed[0]["verified"]
    assert client.get(f"/api/correlations/{listed[0]['id']}", headers=h(client)).json()["best_pattern"] == "ssh_bruteforce_compromise"
    audit = client.get("/api/audit", headers=h(client, "mmanager")).json()
    assert any(e["event_type"] == "alert_correlation" for e in audit)
    assert client.post("/api/correlations", json={"alert_id": seed_id}, headers=h(client, "aaudit")).status_code == 403
    assert client.post("/api/kb/reindex", headers=h(client)).status_code == 403  # réservé au responsable SOC


# ------------------------------------------------------------------ convertisseurs d'évaluation
def test_lanl_converter_applies_wazuh_rules_and_red_team_truth():
    from lab.datasets.convert import convert_lanl

    sc = convert_lanl(FIX / "lanl_auth_sample.txt", FIX / "lanl_redteam_sample.txt", start=0, end=1000)
    rules = [d["rule"]["id"] for d in sc["logs"] if d.get("rule")]
    assert rules.count("60122") == 9 and rules.count("60204") == 1 and "60106" in rules
    assert sc["alert"]["rule"]["id"] == "60204" and sc["ground_truth"]["verdict"] == "true_positive"
    assert len(sc["ground_truth"]["key_events"]) == 1 and sc["stats"]["redteam_events"] == 1
    item = normalize_event(next(d for d in sc["logs"] if not d.get("rule")))
    assert item["event_type"] == "logon" and item["fields"]["target_user"] == "U12"


def test_cicids_converter_maps_labels_to_wazuh_events():
    from lab.datasets.convert import convert_cicids

    sc = convert_cicids([FIX / "cicids_sample.csv"])
    rules = [d["rule"]["id"] for d in sc["logs"] if d.get("rule")]
    assert rules.count("5760") == 10 and rules.count("5763") == 1 and "31103" in rules and rules.count("4151") == 1
    assert sc["ground_truth"]["labels_by_source"]["172.16.0.1"] == ["SSH-Patator", "Web Attack - Sql Injection"]
    assert sc["alert"]["rule"]["level"] == 10 and "T1110.001" in sc["ground_truth"]["techniques"]
    res = AlertCorrelator(SimulationBackend(sc).search_logs).correlate(
        CorrelateAlertsArgs(around=normalize_event(sc["alert"])["timestamp"], src_ip="172.16.0.1"), normalize_event(sc["alert"]))
    assert res["best_pattern"] == "bruteforce_attempt" and not res["verified"]
