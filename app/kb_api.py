"""Routes de la base de connaissances (RAG hybride), de la TI structurée et de la corrélation d'alertes.

    GET  /api/kb/stats                     état de l'index Qdrant, collections, sources, licences, TI
    GET  /api/kb/search                    recherche hybride (dense + BM25 + RRF + filtres + reranking), avec trace
    GET  /api/kb/documents/{doc_id}        document complet (contenu d'origine : XML, YAML, Markdown)
    GET  /api/kb/wazuh-rules/{rule_id}     règle Wazuh exacte, parentes, enfants, décodeur
    POST /api/kb/alert-context             récupération guidée par une alerte (règle -> MITRE -> hybride -> rerank)
    POST /api/kb/reindex                   reconstruction de l'index (responsable SOC)
    GET  /api/ti/cve/{cve}                 CISA KEV + NVD
    GET  /api/ti/kev                       recherche dans le catalogue KEV
    GET  /api/hosts/{host}/vulnerabilities vulnérabilités Wazuh d'un hôte, priorisées avec KEV
    POST /api/correlations                 corrélation d'alertes autour d'une alerte, vérifiée sur les événements bruts
    GET  /api/correlations[/{id}]          corrélations enregistrées
"""

from __future__ import annotations

import json
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from agent.entities import AlertFormatError, normalize_alert
from connectors.base import ConnectorError, parse_iso
from evidence.db import correlations as correlations_t
from evidence.db import utcnow
from gateway.observables import is_internal_ip
from gateway.policy import AnalystIdentity
from gateway.tool_schemas import KB_COLLECTIONS, CorrelateAlertsArgs, HostVulnerabilitiesArgs


class AlertRef(BaseModel):
    alert_id: str | None = Field(default=None, description="Alerte de la file")
    alert: dict[str, Any] | None = Field(default=None, description="Alerte Wazuh (JSON)")
    window_minutes: int = Field(default=120, ge=5, le=1440)


def register_kb_routes(api: APIRouter, *, investigator: Any, queue: Any, current_analyst: Callable[..., AnalystIdentity],
                       require_actor: Callable[[AnalystIdentity], None]) -> None:
    def kb():
        base = investigator.kb
        if base is None:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "base de connaissances désactivée (KB_ENABLED=false)")
        return base

    def resolve_alert(body: AlertRef) -> tuple[dict[str, Any], str | None]:
        if body.alert_id:
            row = queue.get(body.alert_id)
            if row is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"alerte inconnue : {body.alert_id}")
            return row["raw"], row["id"]
        if body.alert:
            return body.alert, None
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "préciser alert_id ou alert")

    # ------------------------------------------------------------ base de connaissances
    @api.get("/kb/stats")
    def kb_stats(_: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        s = investigator.settings
        out = kb().stats()
        out["ti"] = {**investigator.vuln_intel.stats(), "manifest": investigator.vuln_intel.manifest,
                     "abusech_configured": bool(s.abusech_auth_key)}
        out["collections_order"] = list(KB_COLLECTIONS)
        return out

    @api.get("/kb/search")
    def kb_search(q: str = Query(..., min_length=2, max_length=1500), collections: str | None = None,
                  source: str | None = None, document_type: str | None = None, mitre_id: str | None = None,
                  rule_id: str | None = None, platform: str | None = None, severity: str | None = None,
                  mode: str = Query("hybrid", pattern="^(hybrid|dense|sparse)$"), rerank: bool = True,
                  k: int = Query(10, ge=1, le=50), _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        names = [c for c in (collections or "").split(",") if c]
        unknown = [c for c in names if c not in KB_COLLECTIONS]
        if unknown:
            raise HTTPException(422, f"collection(s) inconnue(s) : {', '.join(unknown)}")
        filters: dict[str, Any] = {}
        if source:
            filters["source"] = source
        if document_type:
            filters["document_type"] = document_type
        if mitre_id:
            filters["mitre_ids"] = [t.strip().upper() for t in mitre_id.split(",") if t.strip()]
        if rule_id:
            filters["rule_id"] = rule_id
        if severity:
            filters["severity"] = severity.split(",")
        res = kb().search(q, collections=names or None, filters=filters, limit=k, mode=mode, rerank=rerank,
                          prefer_platform=platform if platform in {"Windows", "Linux", "macOS"} else None)
        return {"query": q, "hits": [h.summary() for h in res.hits], "trace": res.trace}

    @api.get("/kb/documents/{doc_id:path}")
    def kb_document(doc_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        doc = kb().get(doc_id)
        if doc is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"document inconnu : {doc_id}")
        return doc

    @api.get("/kb/wazuh-rules/{rule_id}")
    def kb_rule(rule_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        if not rule_id.isdigit():
            raise HTTPException(422, "identifiant de règle numérique attendu")
        info = kb().wazuh_rule(rule_id)
        if info is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"règle {rule_id} absente de la base")
        return kb()._rule_view(info) | {"text": info["rule"].get("text")}

    @api.post("/kb/alert-context")
    def kb_alert_context(body: AlertRef, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        raw, alert_id = resolve_alert(body)
        src = raw.get("_source", raw)
        ctx = kb().alert_context(src)
        ctx["alert_id"] = alert_id
        return ctx

    @api.post("/kb/reindex", status_code=status.HTTP_202_ACCEPTED)
    def kb_reindex(analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        if "soc_manager" not in analyst.role.split("+"):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "reconstruction de l'index réservée au responsable SOC")
        base = kb()
        if base.state.get("status") == "indexing":
            raise HTTPException(status.HTTP_409_CONFLICT, "indexation déjà en cours")
        base.state["status"] = "outdated"
        base.ensure_index(background=True)
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="kb_reindex", decision="started",
                                  reason="reconstruction de l'index de la base de connaissances")
        return {"status": "indexing"}

    # ------------------------------------------------------------ TI structurée
    @api.get("/ti/cve/{cve}")
    def ti_cve(cve: str, online: bool = True, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        try:
            return investigator.vuln_intel.lookup(cve, allow_online=online and investigator.settings.kb_nvd_online)
        except ConnectorError as exc:
            raise HTTPException(422, str(exc)) from exc

    @api.get("/ti/kev")
    def ti_kev(q: str = "", vendor: str = "", limit: int = Query(50, ge=1, le=500),
               _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        rows = investigator.vuln_intel.search_kev(q, vendor, limit)
        for r in rows:
            r["cwes"] = json.loads(r.pop("cwes_json") or "[]")
        return {"items": rows, "stats": investigator.vuln_intel.stats()["kev"]}

    @api.get("/hosts/{host}/vulnerabilities")
    def host_vulns(host: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        try:
            args = HostVulnerabilitiesArgs(host=host, limit=200)
        except ValueError as exc:
            raise HTTPException(422, "nom d'hôte invalide") from exc
        try:
            vulns = investigator.siem().host_vulnerabilities(args)
        except Exception as exc:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"SIEM injoignable : {exc}") from exc
        items = investigator.vuln_intel.enrich_vulnerabilities(vulns)
        return {"host": host, "items": items, "in_kev": sum(1 for v in items if v["in_kev"]),
                "index": "wazuh-states-vulnerabilities-*"}

    # ------------------------------------------------------------ corrélation d'alertes
    @api.post("/correlations", status_code=status.HTTP_201_CREATED)
    def correlate(body: AlertRef, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        raw, alert_id = resolve_alert(body)
        try:
            seed = normalize_alert(raw)
        except AlertFormatError as exc:
            raise HTTPException(422, str(exc)) from exc
        around = parse_iso(seed.get("timestamp"))
        if around is None:
            raise HTTPException(422, "alerte sans horodatage exploitable")
        f = seed.get("fields") or {}
        src_ip = f.get("source_ip") if f.get("source_ip") and not is_internal_ip(str(f["source_ip"])) else None
        try:
            args = CorrelateAlertsArgs(around=around, window_minutes=body.window_minutes, host=seed.get("host") or None,
                                       src_ip=src_ip)
        except ValueError as exc:
            raise HTTPException(422, f"alerte sans entité corrélable : {exc}") from exc
        try:
            result = investigator.correlator().correlate(args, seed)
        except Exception as exc:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"SIEM injoignable : {exc}") from exc
        result["alert_id"] = alert_id
        result["created_at"] = utcnow()
        result["analyst_id"] = analyst.analyst_id
        with investigator.store.engine.begin() as conn:
            conn.execute(correlations_t.delete().where(correlations_t.c.id == result["id"]))
            conn.execute(correlations_t.insert().values(
                id=result["id"], created_at=result["created_at"], analyst_id=analyst.analyst_id, alert_id=alert_id,
                pattern=result.get("best_pattern"), score=result["score"], verified=bool(result["verified"]),
                alerts=len(result["alerts"]), result_json=json.dumps(result, ensure_ascii=False, default=str)))
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="alert_correlation",
                                  decision=result.get("best_pattern") or "none",
                                  reason=result["conclusion"][:500],
                                  details={"correlation_id": result["id"], "alert_id": alert_id, "score": result["score"],
                                           "verified": result["verified"], "alerts": len(result["alerts"]),
                                           "queries": result["queries"]})
        return result

    @api.get("/correlations")
    def list_correlations(limit: int = Query(50, ge=1, le=500), _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        with investigator.store.engine.connect() as conn:
            rows = conn.execute(select(correlations_t).order_by(correlations_t.c.created_at.desc()).limit(limit)).mappings().all()
        out = []
        for r in rows:
            res = json.loads(r["result_json"])
            out.append({"id": r["id"], "created_at": r["created_at"], "analyst_id": r["analyst_id"], "alert_id": r["alert_id"],
                        "pattern": r["pattern"], "score": r["score"], "verified": bool(r["verified"]), "alerts": r["alerts"],
                        "severity": res.get("severity"), "entities": res.get("entities"), "conclusion": res.get("conclusion")})
        return out

    @api.get("/correlations/{correlation_id}")
    def get_correlation(correlation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        with investigator.store.engine.connect() as conn:
            row = conn.execute(select(correlations_t).where(correlations_t.c.id == correlation_id)).mappings().first()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "corrélation inconnue")
        return json.loads(row["result_json"])

