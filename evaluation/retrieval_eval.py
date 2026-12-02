"""Évaluation de la recherche dans la base de connaissances (séparée de l'évaluation des investigations).

1. Jeu de requêtes annotées (QUERIES) : pour chaque requête, une collection et un critère de pertinence
   (identifiants de documents, de règles, techniques ATT&CK, motif de titre, champ de métadonnées).
   Ablation : BM25 seul, dense seul, hybride (RRF), hybride + reranking. Mesures : Rappel@5, MRR@10, nDCG@10.
2. Récupération guidée par l'alerte (S1 à S6) : règle exacte retrouvée, techniques de la vérité terrain
   couvertes, détection équivalente rattachée à une technique attendue, procédure de réponse adaptée.

    python -m rag.kb eval --out docs/rag_eval.json
"""

from __future__ import annotations

import math
import re
import time
from typing import Any

QUERIES: list[dict[str, Any]] = [
    # --- Règles Wazuh : exactitude (identifiants) et sémantique ---
    {"q": "sshd brute force non existent user", "collection": "wazuh_rules", "rule_ids": ["5712", "5710"]},
    # requête générique : toute règle de corrélation d'échecs d'authentification (fréquence) est pertinente
    {"q": "multiple failed ssh logins from the same source address", "collection": "wazuh_rules",
     "tags_any": ["authentication_failures"], "has_extra": "frequency"},
    {"q": "5715", "collection": "wazuh_rules", "rule_ids": ["5715"], "kind": "exact"},
    {"q": "rule 92900 lsass", "collection": "wazuh_rules", "rule_ids": ["92900"], "kind": "exact"},
    {"q": "successful sudo to root", "collection": "wazuh_rules", "rule_ids": ["5402", "5403", "5401"]},
    {"q": "new user added to the system", "collection": "wazuh_rules", "rule_ids": ["5902"]},
    {"q": "auditd command execution audit-wazuh-c", "collection": "wazuh_rules", "rule_ids": ["80792", "100240", "100241", "100242"]},
    {"q": "lsass process accessed with read permissions credential dumping", "collection": "wazuh_rules", "rule_ids": ["92900", "100220"]},
    {"q": "powershell launched with an encoded command", "collection": "wazuh_rules", "rule_ids": ["100200", "92057", "91809"]},
    {"q": "pkexec privilege escalation CVE-2021-4034", "collection": "wazuh_rules", "rule_ids": ["100242"], "kind": "exact"},
    {"q": "scheduled task was created", "collection": "wazuh_rules", "rule_ids": ["60228", "92154"]},
    # --- MITRE ATT&CK ---
    {"q": "T1003.001", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1003.001"], "kind": "exact"},
    {"q": "dumping credentials from lsass process memory", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1003.001"]},
    {"q": "adversaries abuse cron to schedule recurring execution of malicious code", "collection": "mitre_attack",
     "doc_ids": ["mitre:technique:T1053.003"]},
    {"q": "requesting kerberos service tickets to crack offline", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1558.003"]},
    {"q": "pass the hash lateral movement with ntlm hashes", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1550.002"]},
    {"q": "encrypting files on the victim to extort a ransom", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1486"]},
    {"q": "web shell installed on an internet facing server", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1505.003"]},
    {"q": "one password tried against many accounts", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1110.003"]},
    {"q": "command and control over dns queries", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1071.004"]},
    {"q": "registry run keys startup folder persistence", "collection": "mitre_attack", "doc_ids": ["mitre:technique:T1547.001"]},
    # --- Sigma ---
    {"q": "powershell encoded command line", "collection": "sigma_rules", "mitre": ["T1059.001", "T1027"], "title": r"(?i)encod|base64"},
    {"q": "certutil urlcache download", "collection": "sigma_rules", "title": r"(?i)certutil"},
    {"q": "lsass memory dump with comsvcs minidump", "collection": "sigma_rules", "title": r"(?i)(comsvcs|minidump|lsass)"},
    # ATT&CK v18 : « Disable or Modify Tools » T1562.001 devient T1685 (tactique Defense Impairment)
    {"q": "disable windows defender real time protection", "collection": "sigma_rules", "mitre": ["T1562.001", "T1685"],
     "title": r"(?i)defender"},
    {"q": "suspicious sshd error messages exploitation", "collection": "sigma_rules", "title": r"(?i)(ssh|sshd)"},
    {"q": "crontab modification persistence linux", "collection": "sigma_rules", "mitre": ["T1053.003"]},
    # --- Guides de détection (Elastic, Splunk) ---
    {"q": "ssh brute force followed by successful login", "collection": "detection_guides", "mitre": ["T1110", "T1110.001", "T1110.003"]},
    {"q": "lsass access by unusual process", "collection": "detection_guides", "mitre": ["T1003.001", "T1003"]},
    {"q": "scheduled task creation with schtasks", "collection": "detection_guides", "mitre": ["T1053.005", "T1053"]},
    {"q": "file downloaded with wget or curl to tmp and executed", "collection": "detection_guides", "mitre": ["T1105", "T1059.004"]},
    # --- Réponse aux incidents (NIST, procédures) ---
    {"q": "incident response roles and responsibilities", "collection": "incident_response", "doc_prefix": ["nist:sp800-61r3:2.2"]},
    {"q": "containment and eradication of incidents", "collection": "incident_response",
     "extra": ("csf_elements", r"^RS\.MI"), "doc_prefix": ["playbook:"], "any_of": True},
    {"q": "lessons learned and improvement after an incident", "collection": "incident_response", "extra": ("csf_elements", r"^ID\.IM")},
    {"q": "ssh brute force block source ip lock compromised account", "collection": "incident_response",
     "doc_prefix": ["playbook:ssh-brute-force"]},
    {"q": "decode base64 powershell command and check parent process", "collection": "incident_response",
     "doc_prefix": ["playbook:malicious-powershell"]},
]

MODES = [("bm25", {"mode": "sparse", "rerank": False}), ("dense", {"mode": "dense", "rerank": False}),
         ("hybrid_rrf", {"mode": "hybrid", "rerank": False}), ("hybrid_rrf_rerank", {"mode": "hybrid", "rerank": True})]


def relevant(spec: dict[str, Any], doc: dict[str, Any]) -> bool:
    checks = []
    if "doc_ids" in spec:
        checks.append(doc.get("doc_id") in spec["doc_ids"])
    if "rule_ids" in spec:
        checks.append(doc.get("rule_id") in spec["rule_ids"] and doc.get("source") == "Wazuh")
    if "doc_prefix" in spec:
        checks.append(any(str(doc.get("doc_id", "")).startswith(p) for p in spec["doc_prefix"]))
    if "tags_any" in spec:
        checks.append(bool(set(spec["tags_any"]) & set(doc.get("tags") or [])))
    if "has_extra" in spec:
        checks.append(bool((doc.get("extra") or {}).get(spec["has_extra"])))
    if "extra" in spec:
        key, rx = spec["extra"]
        vals = (doc.get("extra") or {}).get(key) or []
        checks.append(any(re.search(rx, str(v)) for v in (vals if isinstance(vals, list) else [vals])))
    if spec.get("any_of"):
        base = any(checks) if checks else True
    else:
        base = all(checks) if checks else True
    if "mitre" in spec:
        base = base and bool(set(spec["mitre"]) & set(doc.get("mitre_ids") or []))
    if "title" in spec:
        base = base and bool(re.search(spec["title"], str(doc.get("title", ""))))
    return base


def _metrics(rels: list[bool]) -> dict[str, float]:
    first = next((i for i, r in enumerate(rels[:10]) if r), None)
    dcg = sum(1 / math.log2(i + 2) for i, r in enumerate(rels[:10]) if r)
    ideal = sum(1 / math.log2(i + 2) for i in range(min(10, max(1, sum(rels[:10])))))
    return {"recall@5": 1.0 if any(rels[:5]) else 0.0, "mrr@10": 0.0 if first is None else 1.0 / (first + 1),
            "ndcg@10": dcg / ideal if ideal else 0.0, "hit@1": 1.0 if rels[:1] and rels[0] else 0.0}


def evaluate_queries(kb: Any, modes: list[tuple[str, dict[str, Any]]] = MODES) -> dict[str, Any]:
    rows = []
    summary: dict[str, dict[str, float]] = {}
    for name, opts in modes:
        agg: dict[str, list[float]] = {}
        t0 = time.time()
        for spec in QUERIES:
            res = kb.search(spec["q"], collections=[spec["collection"]], limit=10, **opts)
            rels = [relevant(spec, h.doc) for h in res.hits]
            m = _metrics(rels)
            for k, v in m.items():
                agg.setdefault(k, []).append(v)
            rows.append({"mode": name, "query": spec["q"], "collection": spec["collection"], "kind": spec.get("kind", "semantic"),
                         **{k: round(v, 3) for k, v in m.items()},
                         "top": [h.doc.get("doc_id") for h in res.hits[:3]]})
        summary[name] = {k: round(sum(v) / len(v), 3) for k, v in agg.items()}
        summary[name]["ms_per_query"] = round((time.time() - t0) * 1000 / len(QUERIES), 1)
        exact = [r for r in rows if r["mode"] == name and r["kind"] == "exact"]
        summary[name]["exact_hit@1"] = round(sum(r["hit@1"] for r in exact) / max(1, len(exact)), 3)
    return {"summary": summary, "rows": rows, "queries": len(QUERIES)}


def evaluate_alerts(kb: Any) -> list[dict[str, Any]]:
    from connectors.simulation import list_scenarios, load_scenario

    out = []
    for sid in list_scenarios():
        sc = load_scenario(sid)
        alert = sc["alert"].get("_source", sc["alert"])
        truth = sc.get("ground_truth", {})
        expected = set(truth.get("techniques", [])) | set(truth.get("acceptable_techniques", []))
        t0 = time.time()
        ctx = kb.alert_context(alert)
        techs = {t["id"] for t in ctx["techniques"]}
        detections = [h for hits in ctx["detections"].values() for h in hits]
        benign = truth.get("verdict") == "false_positive"  # pas de technique attendue : critère sans objet
        det_ok = None if benign else any(set(h.get("mitre_ids") or []) & expected for h in detections)
        proc = [h.get("playbook") or h.get("doc_id") for h in ctx["procedures"]]
        out.append({"scenario": sid, "rule_id": ctx["alert"]["rule_id"], "rule_found": ctx["rule"] is not None,
                    "techniques": sorted(techs), "technique_in_truth": None if benign else bool(techs & expected),
                    "detections": len(detections), "detection_matches_truth": det_ok,
                    "procedures": proc[:3], "elapsed_ms": int((time.time() - t0) * 1000)})
    return out


def _rate(values: list[bool | None]) -> float:
    vals = [v for v in values if v is not None]
    return round(sum(vals) / len(vals), 3) if vals else 0.0


def run(kb: Any) -> dict[str, Any]:
    q = evaluate_queries(kb)
    alerts = evaluate_alerts(kb)
    st = kb.stats()
    return {"summary": {"index": {"status": st["status"], "encoder": st["encoder"], "reranker": st["reranker"],
                                  "documents": sum(c["indexed"] for c in st["collections"].values())},
                        "queries": q["summary"],
                        "alerts": {"rule_found": _rate([a["rule_found"] for a in alerts]),
                                   "technique_in_truth": _rate([a["technique_in_truth"] for a in alerts]),
                                   "detection_matches_truth": _rate([a["detection_matches_truth"] for a in alerts]),
                                   "ms_per_alert": round(sum(a["elapsed_ms"] for a in alerts) / len(alerts))}},
            "query_rows": q["rows"], "alert_rows": alerts}
