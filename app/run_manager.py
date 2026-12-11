"""Exécution des investigations en arrière-plan pour l'API (EF-18, EF-19, EF-20).

Pour chaque investigation lancée par le service : fil d'événements temps réel,
consommation du budget en direct, plan courant, consignes de l'analyste et arrêt manuel.
"""

from __future__ import annotations

import copy
import queue
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from agent.graph import RunControl
from agent.runner import InvestigationOutcome, Investigator, new_investigation_id
from evidence.db import utcnow
from gateway.approval import DatabaseApprover
from gateway.policy import BudgetUsage


@dataclass
class RunState:
    investigation_id: str
    analyst_id: str
    status: str = "queued"  # queued | running | completed | stopped | error
    events: list[dict[str, Any]] = field(default_factory=list)
    directives: "queue.Queue[dict[str, Any]]" = field(default_factory=queue.Queue)
    control: RunControl = field(default_factory=RunControl)
    usage: BudgetUsage = field(default_factory=BudgetUsage)
    outcome: InvestigationOutcome | None = None
    error: str | None = None
    created_at: str = field(default_factory=utcnow)

    @property
    def active(self) -> bool:
        return self.status in {"queued", "running"}


class RunManager:
    def __init__(self, investigator: Investigator, max_workers: int = 2,
                 on_finish: Callable[[RunState], None] | None = None):
        self.investigator = investigator
        timeout = float(investigator.policy.approval.get("timeout_s", 900))
        self.approver = DatabaseApprover(investigator.settings.database_url, timeout_s=timeout)
        self.pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="investigation")
        self.runs: dict[str, RunState] = {}
        self._lock = threading.Lock()
        self.on_finish = on_finish
        self.listener: Callable[[str, dict[str, Any]], None] | None = None  # temps réel (app/live.py)

    def _emit(self, run: RunState, event: dict[str, Any]) -> None:
        """Ajoute un événement au fil de l'investigation et le pousse en temps réel."""
        with self._lock:
            event = dict(event, seq=len(run.events) + 1)
            run.events.append(event)
        if self.listener is not None:
            try:
                self.listener(run.investigation_id, event)
            except Exception:  # pragma: no cover
                pass

    def start(self, alert: dict[str, Any], *, analyst_id: str, autonomy_level: str | None,
              scenario: dict[str, Any] | None, metadata_extra: dict[str, Any] | None = None) -> RunState:
        inv_id = new_investigation_id()
        run = RunState(inv_id, analyst_id)
        with self._lock:
            self.runs[inv_id] = run

        def on_event(event: dict[str, Any]) -> None:
            self._emit(run, event)

        def job() -> None:
            run.status = "running"
            try:
                outcome = self.investigator.investigate(
                    alert, analyst_id=analyst_id, autonomy_level=autonomy_level, approver=self.approver,
                    scenario=scenario, on_event=on_event, directives=run.directives, investigation_id=inv_id,
                    control=run.control, usage=run.usage, metadata_extra=metadata_extra)
                run.outcome = outcome
                run.status = outcome.status
                run.error = outcome.error
            except Exception as exc:  # erreur de démarrage (alerte invalide, etc.)
                run.status, run.error = "error", f"{type(exc).__name__}: {exc}"
                on_event({"type": "run_error", "investigation_id": inv_id, "error": run.error})
            if self.on_finish:
                try:
                    self.on_finish(run)
                except Exception:  # pragma: no cover - le rappel ne doit pas masquer le résultat
                    pass

        self.pool.submit(job)
        return run

    def get(self, investigation_id: str) -> RunState | None:
        return self.runs.get(investigation_id)

    def events(self, investigation_id: str, after: int = 0) -> list[dict[str, Any]]:
        run = self.runs.get(investigation_id)
        if run is None:
            return []
        with self._lock:
            return [e for e in run.events if e["seq"] > after]

    def add_directive(self, investigation_id: str, directive: dict[str, Any]) -> bool:
        run = self.runs.get(investigation_id)
        if run is None or not run.active:
            return False
        run.directives.put(directive)
        self._emit(run, {"type": "directive", "at": utcnow(),
                         "investigation_id": investigation_id, "directive_type": directive.get("type"),
                         "text": directive.get("text", ""), "hypothesis_id": directive.get("hypothesis_id"),
                         "analyst_id": directive.get("analyst_id")})
        return True

    def stop(self, investigation_id: str, *, analyst_id: str, reason: str) -> bool:
        """Arrêt manuel : l'agent n'appelle plus d'outil, les validations en attente sont refusées."""
        run = self.runs.get(investigation_id)
        if run is None or not run.active:
            return False
        run.control.request_stop(analyst_id, reason)
        for pending in self.approver.pending(investigation_id):
            self.approver.decide(pending["id"], approved=False, analyst_id=analyst_id,
                                 reason=f"investigation arrêtée : {reason}" if reason else "investigation arrêtée")
        self._emit(run, {"type": "stop_requested", "at": utcnow(),
                         "investigation_id": investigation_id, "analyst_id": analyst_id, "reason": reason})
        return True

    def shutdown(self) -> None:
        """Arrêt du service : les investigations actives sont arrêtées proprement (preuves et audit conservés)."""
        for inv_id, run in list(self.runs.items()):
            if run.active:
                self.stop(inv_id, analyst_id="system", reason="arrêt du service")
        self.pool.shutdown(wait=False, cancel_futures=True)

    def live_plan(self, investigation_id: str) -> dict[str, Any] | None:
        """Plan courant reconstitué depuis les événements : dernier plan, puis étapes démarrées et observées."""
        run = self.runs.get(investigation_id)
        if run is None:
            return None
        with self._lock:
            events = list(run.events)
        plans = [e for e in events if e.get("type") == "plan"]
        if not plans:
            return {"steps": [], "revisions": [], "hypotheses": []}
        last = plans[-1]
        steps = {s["id"]: copy.deepcopy(s) for s in last.get("steps", [])}
        order = [s["id"] for s in last.get("steps", [])]
        for e in events[events.index(last) + 1:]:
            sid = e.get("step_id")
            if e.get("type") == "step_start":
                if sid not in steps:
                    steps[sid] = {"id": sid, "objective": e.get("objective", ""), "tool": e.get("tool", ""),
                                  "args": e.get("args", {}), "status": "running"}
                    order.append(sid)
                steps[sid]["status"] = "running"
            elif e.get("type") == "observation" and sid in steps:
                steps[sid]["status"] = "done" if e.get("status") == "ok" else "failed"
                steps[sid]["result"] = e.get("summary", "")
                steps[sid]["evidence_ids"] = e.get("evidence_ids", [])
        revisions = [{"at": p.get("at"), "version": p.get("version"), "mode": p.get("mode"),
                      "rationale": p.get("rationale", ""), "changes": p.get("changes", [])} for p in plans]
        return {"steps": [steps[i] for i in order], "revisions": revisions, "hypotheses": last.get("hypotheses", [])}
