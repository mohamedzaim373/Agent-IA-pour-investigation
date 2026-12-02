"""Vues composées par le serveur pour l'interface de l'analyste.

Toutes les données viennent de la base (investigations, preuves, rapports,
approbations, alertes), du journal d'audit et, pour une enquête en cours, du fil
d'événements du RunManager. Rien n'est calculé à partir de valeurs figées : les
budgets et classes de risque sont lus dans la politique en vigueur.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import func, select

from agent.entities import extract_observables
from evidence.db import approvals as approvals_t
from evidence.db import audit_log, investigations
from gateway.audit import AuditEntry

TI_SOURCES = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "misp": "MISP", "otx": "OTX"}
LOG_TOOLS = {"search_logs", "get_process_tree"}


def _usage_from_audit(entries: list[AuditEntry]) -> dict[str, Any]:
    end = next((e for e in reversed(entries) if e.event_type == "run_end"), None)
    if end and isinstance(end.details, dict) and end.details.get("usage"):
        return end.details["usage"]
    calls = sum(1 for e in entries if e.event_type in {"tool_call", "tool_error"})
    tokens = max((int((e.details or {}).get("tokens_total") or 0) for e in entries if e.event_type == "llm_call"),
                 default=0)
    return {"total_calls": calls, "tokens": tokens, "steps": sum(1 for e in entries if e.event_type in
                                                                  {"tool_call", "tool_denied", "tool_error"})}


class Views:
    def __init__(self, investigator: Any, manager: Any, alert_queue: Any):
        self.inv = investigator
        self.manager = manager
        self.alerts = alert_queue
        self.policy = investigator.policy

    # ------------------------------------------------------------ utilitaires
    def _risk(self, tool: str | None) -> str:
        return str(self.policy.tools.get(tool or "", {}).get("risk", "read_internal"))

    def _budget(self, usage: dict[str, Any], elapsed: float) -> dict[str, Any]:
        b = self.policy.budgets
        return {
            "steps": {"used": int(usage.get("steps") or 0), "max": int(b.get("max_steps", 30))},
            "tool_calls": {"used": int(usage.get("total_calls") or 0), "max": int(b.get("max_tool_calls", 40))},
            "tokens": {"used": int(usage.get("tokens") or 0), "max": int(b.get("max_tokens", 100_000))},
            "duration_s": {"used": round(float(usage.get("elapsed_s") or elapsed), 1),
                           "max": int(b.get("max_duration_s", 600))},
        }

    def _report(self, inv_id: str) -> dict[str, Any] | None:
        return self.inv.store.get_report(inv_id)

    def pending_counts(self) -> dict[str, int]:
        with self.inv.store.engine.connect() as conn:
            rows = conn.execute(select(approvals_t.c.investigation_id, func.count())
                                .where(approvals_t.c.status == "pending")
                                .group_by(approvals_t.c.investigation_id)).all()
        return {r[0]: int(r[1]) for r in rows}

    # ----------------------------------------------------------- investigation
    def summary(self, row: dict[str, Any], pending: dict[str, int] | None = None,
                audit_entries: list[AuditEntry] | None = None) -> dict[str, Any]:
        from connectors.base import parse_iso

        inv_id = row["id"]
        run = self.manager.get(inv_id)
        meta = row.get("metadata") or {}
        pending_n = (pending if pending is not None else self.pending_counts()).get(inv_id, 0)
        if run is not None and run.active:
            status = "waiting_approval" if pending_n else ("queued" if run.status == "queued" else "running")
            usage = run.usage.snapshot()
        else:
            status = row["status"]
            usage = meta.get("usage") or _usage_from_audit(audit_entries if audit_entries is not None
                                                          else self.inv.audit.entries(inv_id))
        start = parse_iso(row.get("created_at"))
        end = parse_iso(row.get("finished_at"))
        from datetime import datetime, timezone

        elapsed = ((end or datetime.now(timezone.utc)) - start).total_seconds() if start else 0.0
        alert_row = self.alerts.by_investigation(inv_id)
        return {
            "id": inv_id,
            "status": status,
            "verdict": row.get("verdict"),
            "autonomy_level": row.get("autonomy_level"),
            "analyst_id": row.get("analyst_id"),
            "created_at": row.get("created_at"),
            "finished_at": row.get("finished_at"),
            "stop_reason": (run.error if run and run.error else None) or row.get("stop_reason"),
            "alert": row.get("alert") or {},
            "alert_id": alert_row["id"] if alert_row else None,
            "budget": self._budget(usage, elapsed),
            "versions": {k: meta.get(k) for k in ("llm", "prompts", "policy", "connectors", "attack_kb", "backend")},
            "autonomy": meta.get("autonomy"),
            "scenario": meta.get("scenario"),
            "policy_max_level": self.policy.max_level,
            "pending_approvals": pending_n,
        }

    def list(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.inv.store.list_investigations(limit)
        pending = self.pending_counts()
        return [self.summary(r, pending) for r in rows]

    # ------------------------------------------------------------------- plan
    def plan(self, inv_id: str) -> dict[str, Any]:
        row = self.inv.store.get_investigation(inv_id) or {}
        meta = row.get("metadata") or {}
        run = self.manager.get(inv_id)
        entries = self.inv.audit.entries(inv_id)
        if run is not None and run.active:
            live = self.manager.live_plan(inv_id) or {"steps": [], "revisions": []}
            steps, revisions = live["steps"], live["revisions"]
        elif meta.get("final_plan"):
            steps = meta["final_plan"].get("steps", [])
            revisions = meta.get("replan_log", [])
        else:  # investigation menée hors du service (CLI) et non terminée : dernier plan journalisé
            plans = [e for e in entries if e.event_type == "plan"]
            steps = (plans[-1].details or {}).get("steps", []) if plans else []
            revisions = [{"at": e.ts, "version": (e.details or {}).get("version"), "mode": e.decision,
                          "rationale": e.reason or "", "changes": (e.details or {}).get("changes", [])} for e in plans]
        directives = [{"at": e.ts, "analyst_id": e.actor.split(":", 1)[-1], "type": e.decision, "text": e.reason or "",
                       "hypothesis_id": (e.details or {}).get("hypothesis_id")}
                      for e in entries if e.event_type == "analyst_directive"]
        if run is not None and run.active:  # consignes transmises, pas encore prises en compte par le plan
            known = {(d["type"], d["text"]) for d in directives}
            for e in run.events:
                if e.get("type") == "directive" and (e.get("directive_type"), e.get("text")) not in known:
                    directives.append({"at": e.get("at"), "analyst_id": e.get("analyst_id"),
                                       "type": e.get("directive_type"), "text": e.get("text", ""),
                                       "hypothesis_id": e.get("hypothesis_id"), "pending": True})
        return {"steps": steps, "revisions": revisions, "directives": directives}

    # ------------------------------------------------------------- hypothèses
    def hypotheses(self, inv_id: str) -> list[dict[str, Any]]:
        rep = self._report(inv_id)
        entries = self.inv.audit.entries(inv_id)
        raw: list[dict[str, Any]] = []
        if rep:
            raw = rep["report"].get("hypotheses") or []
        if not raw:
            live = self.manager.live_plan(inv_id) if self.manager.get(inv_id) else None
            raw = (live or {}).get("hypotheses") or []
        if not raw:
            row = self.inv.store.get_investigation(inv_id) or {}
            raw = (row.get("metadata") or {}).get("hypotheses") or []
        if not raw:
            q = next((e for e in entries if e.event_type == "qualification"), None)
            raw = ((q.details or {}).get("hypotheses") if q else None) or []
        invalidated = {(e.details or {}).get("hypothesis_id"): e for e in entries
                       if e.event_type == "analyst_directive" and e.decision == "invalidate_hypothesis"}
        out = []
        for h in raw:
            item = dict(h)
            if item.get("id") in invalidated:
                d = invalidated[item["id"]]
                item["status"] = "invalidated"
                item["invalidated_by"] = d.actor.split(":", 1)[-1]
                item["rationale"] = d.reason or item.get("rationale", "")
            out.append(item)
        return out

    # ------------------------------------------------------------ observables
    def observables(self, inv_id: str) -> list[dict[str, Any]]:
        row = self.inv.store.get_investigation(inv_id) or {}
        evidence = self.inv.store.list(inv_id)
        entries = self.inv.audit.entries(inv_id)
        rep = self._report(inv_id)
        domains = self.policy.internal_domains
        obs: dict[str, dict[str, Any]] = {}

        def key(t: str, v: str) -> str:
            return f"{t}:{str(v).lower()}"

        def add(o: dict[str, Any], first_seen: str | None, ev_id: str | None, origin: str) -> None:
            k = key(o["type"], o["value"])
            cur = obs.setdefault(k, {"type": o["type"], "value": o["value"], "internal": bool(o.get("internal")),
                                     "first_seen": first_seen, "evidence_ids": [], "enrichments": [],
                                     "verdict": None, "exposed": False, "origin": origin})
            if first_seen and (not cur["first_seen"] or first_seen < cur["first_seen"]):
                cur["first_seen"] = first_seen
            if ev_id and ev_id not in cur["evidence_ids"]:
                cur["evidence_ids"].append(ev_id)

        alert = row.get("alert") or {}
        for o in extract_observables(alert, domains):
            add(o, alert.get("timestamp"), None, "alerte")
        for ev in evidence:
            if ev.tool in LOG_TOOLS:
                for o in extract_observables(ev.excerpt, domains):
                    add(o, ev.observed_at, ev.evidence_id, "journaux")
        for ev in evidence:
            if ev.tool not in {"misp_lookup", "ti_lookup"}:
                continue
            value = ev.excerpt.get("queried") or ev.excerpt.get("value") or ev.query.get("value")
            otype = ev.query.get("type") or ev.excerpt.get("type") or "autre"
            if not value:
                continue
            add({"type": otype, "value": value, "internal": False}, None, None, "enrichissement")
            cur = obs[key(otype, value)]
            src = TI_SOURCES.get(str(ev.excerpt.get("source", "")).lower(), str(ev.excerpt.get("source", "")))
            cur["enrichments"].append({"source": src, "verdict": ev.excerpt.get("verdict", "unknown"),
                                       "score": ev.excerpt.get("score"), "details": ev.summary,
                                       "evidence_id": ev.evidence_id})
            if ev.tool == "ti_lookup":
                cur["exposed"] = True
        # Recherches sans résultat (absent de MISP) : visibles via l'audit, sans preuve.
        for e in entries:
            if e.event_type != "tool_call" or e.tool not in {"misp_lookup", "ti_lookup"}:
                continue
            params = e.params or {}
            value, otype = params.get("value"), params.get("type", "autre")
            if not value:
                continue
            add({"type": otype, "value": value, "internal": False}, None, None, "enrichissement")
            cur = obs[key(otype, value)]
            if e.tool == "ti_lookup":
                cur["exposed"] = True
            if int((e.details or {}).get("items") or 0) == 0:
                src = "MISP" if e.tool == "misp_lookup" else "TI externe"
                if not any(x["source"] == src for x in cur["enrichments"]):
                    cur["enrichments"].append({"source": src, "verdict": "unknown", "score": None,
                                               "details": "aucune correspondance", "evidence_id": None,
                                               "audit_seq": e.seq})
        if rep:
            for c in rep["report"].get("iocs") or []:
                k = key(c.get("type", ""), c.get("value", ""))
                if k in obs:
                    obs[k]["verdict"] = c.get("verdict")
        order = {"ip": 0, "domain": 1, "url": 2, "sha256": 3, "sha1": 3, "md5": 3, "user": 4, "host": 5,
                 "process": 6, "filename": 7, "registry": 8}
        return sorted(obs.values(), key=lambda o: (order.get(o["type"], 9), o["value"]))

    # ---------------------------------------------------------- appels d'outils
    def tool_calls(self, inv_id: str) -> list[dict[str, Any]]:
        entries = self.inv.audit.entries(inv_id)
        evidence = self.inv.store.list(inv_id)
        ev_by_seq: dict[int, list[str]] = {}
        for ev in evidence:
            ev_by_seq.setdefault(ev.audit_seq, []).append(ev.evidence_id)
        injected = {int((e.details or {}).get("audit_seq") or 0) for e in entries if e.event_type == "injection_detected"}
        out = []
        for e in entries:
            d = e.details or {}
            if e.event_type in {"tool_call", "tool_denied", "tool_error"}:
                status = {"tool_call": "ok", "tool_denied": "denied", "tool_error": "error"}[e.event_type]
                out.append({
                    "seq": e.seq, "at": e.ts, "tool": e.tool, "params": e.params or {}, "risk": self._risk(e.tool),
                    "status": status, "decision": e.decision, "reason": e.reason, "justification": d.get("justification"),
                    "items": d.get("items"), "duration_ms": e.duration_ms, "result_hash": e.result_hash,
                    "evidence_ids": ev_by_seq.get(e.seq, []), "injection": e.seq in injected,
                    "approval": d.get("approval"), "rule": d.get("rule"),
                })
            elif e.event_type == "approval_decision" and e.decision == "rejected":
                out.append({
                    "seq": e.seq, "at": e.ts, "tool": e.tool, "params": e.params or {}, "risk": self._risk(e.tool),
                    "status": "rejected", "decision": "rejected", "reason": e.reason, "justification": None,
                    "items": None, "duration_ms": None, "result_hash": None, "evidence_ids": [], "injection": False,
                    "approval": {"analyst_id": e.actor.split(":", 1)[-1], "reason": e.reason,
                                 "approval_id": d.get("approval_id")}, "rule": "EF-19",
                })
        return out

    # ------------------------------------------------------------ chronologie
    def timeline(self, inv_id: str) -> dict[str, Any]:
        rep = self._report(inv_id)
        if rep:
            names = {t["technique_id"]: t for t in rep["report"].get("techniques") or []}
            events = []
            for e in rep["report"].get("timeline") or []:
                tid = (e.get("techniques") or [None])[0]
                t = names.get(tid) if tid else None
                events.append(dict(e, technique={"id": tid, "name": t.get("name", "") if t else "",
                                                 "tactics": t.get("tactics", []) if t else []} if tid else None))
            return {"provisional": False, "events": events}
        # Enquête en cours : preuves brutes des journaux, triées (chronologie provisoire).
        seen: dict[str, dict[str, Any]] = {}
        for ev in self.inv.store.list(inv_id):
            if ev.tool not in LOG_TOOLS or not ev.observed_at:
                continue
            ref = ev.raw_ref or ev.evidence_id
            if ref in seen:
                seen[ref]["evidence_ids"].append(ev.evidence_id)
                continue
            seen[ref] = {"timestamp": ev.observed_at, "host": ev.host, "description": ev.summary, "kind": "observed",
                         "confidence": 0.5, "evidence_ids": [ev.evidence_id], "techniques": [], "technique": None}
        events = sorted(seen.values(), key=lambda x: x["timestamp"])
        return {"provisional": True, "events": events}

    # ----------------------------------------------------------------- ATT&CK
    def attack(self, inv_id: str) -> dict[str, Any]:
        rep = self._report(inv_id)
        if rep:
            return {"provisional": False, "techniques": rep["report"].get("techniques") or []}
        by_seq: dict[int, list[Any]] = {}
        for ev in self.inv.store.list(inv_id):
            if ev.tool == "attack_search":
                by_seq.setdefault(ev.audit_seq, []).append(ev)
        techniques: dict[str, dict[str, Any]] = {}
        for evs in by_seq.values():
            top = evs[0]
            ex = top.excerpt
            tid = ex.get("technique_id")
            if not tid:
                continue
            cur = techniques.setdefault(tid, {
                "technique_id": tid, "name": ex.get("name", ""), "tactics": ex.get("tactics", []),
                "confidence": round(float(ex.get("score") or 0) * 0.6, 2), "evidence_ids": [], "fragment_ids": [],
                "justification": f"Candidat proposé par le RAG pour « {top.query.get('query', '')[:120]} » "
                                 "(provisoire, en attente du rapport).",
            })
            cur["evidence_ids"].append(top.evidence_id)
            if ex.get("fragment_id") and ex["fragment_id"] not in cur["fragment_ids"]:
                cur["fragment_ids"].append(ex["fragment_id"])
        return {"provisional": True, "techniques": list(techniques.values())}

    # ------------------------------------------------------------- statistiques
    def stats(self) -> dict[str, Any]:
        rows = self.inv.store.list_investigations(10_000)
        pending = self.pending_counts()
        summaries = [self.summary(r, pending) for r in rows[:500]]
        closed = [s for s in summaries if s["status"] in {"completed", "stopped"}]
        with self.inv.store.engine.connect() as conn:
            counts = dict(conn.execute(select(audit_log.c.event_type, func.count())
                                       .where(audit_log.c.event_type.in_(["tool_denied", "injection_detected",
                                                                         "approval_decision", "tool_call"]))
                                       .group_by(audit_log.c.event_type)).all())
            total_inv = conn.execute(select(func.count()).select_from(investigations)).scalar_one()

        def avg(values: list[float]) -> float:
            return round(sum(values) / len(values), 2) if values else 0.0

        by_status: dict[str, int] = {}
        by_verdict: dict[str, int] = {}
        for s in summaries:
            by_status[s["status"]] = by_status.get(s["status"], 0) + 1
            key = s["verdict"] or "none"
            by_verdict[key] = by_verdict.get(key, 0) + 1
        return {
            "investigations": total_inv,
            "by_status": by_status,
            "by_verdict": by_verdict,
            "pending_approvals": sum(pending.values()),
            "avg_duration_s": avg([s["budget"]["duration_s"]["used"] for s in closed]),
            "avg_tool_calls": avg([s["budget"]["tool_calls"]["used"] for s in closed]),
            "blocked_actions": int(counts.get("tool_denied", 0)),
            "injections_detected": int(counts.get("injection_detected", 0)),
            "tool_calls": int(counts.get("tool_call", 0)),
            "alerts_new": len(self.alerts.list(status="new")),
        }


def approval_view(row: dict[str, Any], policy: Any) -> dict[str, Any]:
    out = dict(row)
    out["risk"] = row.get("risk") or str(policy.tools.get(row.get("tool", ""), {}).get("risk", "read_internal"))
    return out


def audit_view(e: AuditEntry) -> dict[str, Any]:
    d = e.to_dict()
    return d


def raw_chain(engine: Any) -> list[dict[str, Any]]:
    """Lignes brutes du journal (champs exacts entrant dans l'empreinte), pour la vérification locale."""
    with engine.connect() as conn:
        rows = conn.execute(select(audit_log).order_by(audit_log.c.seq)).mappings().all()
    return [dict(r) for r in rows]


def json_loads(text: str | None) -> Any:
    return json.loads(text) if text else None
