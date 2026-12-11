"""Campagnes d'évaluation lancées depuis l'interface (chapitre 14).

Une campagne rejoue les scénarios du laboratoire dans une base séparée
(investigation_lab/runs/eval-<date>/) pour ne pas mêler ses investigations et son
audit à ceux du SOC ; seuls la synthèse et les résultats par scénario sont conservés
dans la base principale (table evaluations).
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from evidence.db import evaluations, get_engine, utcnow


def scenario_kind(scenario: dict[str, Any]) -> str:
    truth = scenario.get("ground_truth", {})
    if truth.get("injection_events") or scenario.get("adversarial"):
        return "adversarial"
    if truth.get("verdict") == "false_positive":
        return "false_positive"
    return "attack"


class EvaluationService:
    def __init__(self, investigator: Any):
        self.inv = investigator
        self.engine = get_engine(investigator.settings.database_url)
        self._lock = threading.Lock()
        self._running: str | None = None

    @property
    def running(self) -> str | None:
        return self._running

    def start(self, *, requested_by: str, level: str = "N2", scenarios: list[str] | None = None) -> str:
        from connectors.simulation import list_scenarios

        with self._lock:
            if self._running:
                raise RuntimeError(f"une campagne est déjà en cours ({self._running})")
            run_id = f"EVAL-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"
            self._running = run_id
        ids = scenarios or list_scenarios()
        with self.engine.begin() as conn:
            conn.execute(evaluations.insert().values(
                id=run_id, started_at=utcnow(), status="running", requested_by=requested_by,
                params_json=json.dumps({"level": level, "scenarios": ids, "llm": self.inv.settings.effective_llm}),
            ))
        threading.Thread(target=self._run, args=(run_id, level, ids, requested_by), daemon=True,
                         name=f"evaluation-{run_id}").start()
        return run_id

    def _run(self, run_id: str, level: str, ids: list[str], analyst: str) -> None:
        from agent.runner import Investigator
        from config.settings import load_settings
        from connectors.simulation import load_scenario
        from evaluation.metrics import aggregate
        from evaluation.run_eval import evaluate_scenario

        try:
            base = self.inv.settings
            out_dir = base.runs_dir / run_id.lower()
            settings = load_settings(**{**base.__dict__, "backend": "simulation", "data_dir": out_dir / "data",
                                        "runs_dir": out_dir / "reports", "db_url": ""})
            evaluator = Investigator(settings, policy=self.inv.policy, identities=self.inv.identities, rag=self.inv.rag)
            rows = []
            for sid in ids:
                scenario = load_scenario(sid)
                row = evaluate_scenario(evaluator, scenario, analyst=analyst, level=level)
                truth = scenario.get("ground_truth", {})
                row.update({"name": scenario.get("name"), "kind": scenario_kind(scenario),
                            "expected_techniques": truth.get("techniques", [])})
                row.pop("report", None)
                rows.append(row)
                self._save(run_id, rows=rows)
            self._save(run_id, rows=rows, summary=aggregate(rows), status="completed")
        except Exception as exc:  # la campagne échoue proprement, l'erreur est conservée
            self._save(run_id, status="error", error=f"{type(exc).__name__}: {exc}")
        finally:
            with self._lock:
                self._running = None
            self._notify(run_id)

    def _notify(self, run_id: str) -> None:
        bus = getattr(self, "bus", None)
        if bus is not None:
            bus.publish(["evaluations"], source="evaluation", type="evaluation", evaluation_id=run_id)

    def _save(self, run_id: str, *, rows: list[dict[str, Any]] | None = None, summary: dict[str, Any] | None = None,
              status: str | None = None, error: str | None = None) -> None:
        values: dict[str, Any] = {}
        if rows is not None:
            values["rows_json"] = json.dumps(rows, ensure_ascii=False, default=str)
        if summary is not None:
            values["summary_json"] = json.dumps(summary, ensure_ascii=False, default=str)
        if status:
            values["status"] = status
            if status != "running":
                values["finished_at"] = utcnow()
        if error:
            values["error"] = error
        with self.engine.begin() as conn:
            conn.execute(evaluations.update().where(evaluations.c.id == run_id).values(**values))
        self._notify(run_id)

    def _row(self, r: Any) -> dict[str, Any]:
        return {"id": r["id"], "started_at": r["started_at"], "finished_at": r["finished_at"], "status": r["status"],
                "requested_by": r["requested_by"], "params": json.loads(r["params_json"] or "{}"),
                "summary": json.loads(r["summary_json"]) if r["summary_json"] else None,
                "rows": json.loads(r["rows_json"]) if r["rows_json"] else [], "error": r["error"]}

    def list(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(select(evaluations).order_by(evaluations.c.started_at.desc()).limit(limit)).mappings().all()
        return [self._row(r) for r in rows]

    def get(self, run_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(evaluations).where(evaluations.c.id == run_id)).mappings().first()
        return self._row(row) if row else None

    def recover(self) -> None:
        """Au démarrage : une campagne restée « running » (service redémarré) est marquée en erreur."""
        with self.engine.begin() as conn:
            conn.execute(evaluations.update().where(evaluations.c.status == "running")
                         .values(status="error", finished_at=utcnow(), error="service redémarré pendant la campagne"))
