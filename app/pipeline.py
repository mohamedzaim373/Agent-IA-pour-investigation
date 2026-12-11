"""Chaîne automatique du SOC : alertes Wazuh -> incidents corrélés -> investigation IA -> ticket.

    Wazuh ──(webhook / lecture périodique de wazuh-alerts-*)──► alerte
        └─ rattachée à un incident ouvert qui partage un hôte, une IP source ou un compte dans la fenêtre
           de corrélation (sinon : nouvel incident si le niveau de l'alerte atteint le seuil)
              └─ période de regroupement (aucune nouvelle alerte pendant PIPELINE_QUIET_S, au plus
                 PIPELINE_MAX_HOLD_S) ──► investigation par l'agent (LLM Groq) sur l'alerte la plus grave,
                 avec le contexte de toutes les alertes de l'incident
                    └─ rapport ──► ticket SOC (GLPI) systématique ; suivi ajouté au ticket si de nouvelles
                       alertes relancent l'investigation

Aucun clic n'est nécessaire : l'analyste reçoit des incidents déjà investigués et un ticket. Les actions de
réponse restent des recommandations (jamais exécutées automatiquement).
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import select

from agent.correlation import entities_of
from agent.entities import AlertFormatError, normalize_alert
from connectors.base import parse_iso
from evidence.db import get_engine, incident_alerts, incidents as incidents_t, utcnow

ACTIVE = {"collecting", "investigating"}
STATUS_LABELS = {"collecting": "Regroupement des alertes", "investigating": "Investigation en cours",
                 "investigated": "Investigué", "error": "Erreur", "closed": "Clos"}


def _loads(v: str | None, default: Any) -> Any:
    try:
        return json.loads(v) if v else default
    except ValueError:
        return default


class IncidentEngine:
    def __init__(self, *, settings: Any, investigator: Any, queue: Any, manager: Any, tickets: Any,
                 clock: Callable[[], float] = time.monotonic):
        self.settings = settings
        self.investigator = investigator
        self.queue = queue
        self.manager = manager
        self.tickets = tickets
        self.engine = get_engine(settings.database_url)
        self.clock = clock
        self._lock = threading.RLock()
        self._last_arrival: dict[str, float] = {}
        self._opened: dict[str, float] = {}
        self._new_since: dict[str, int] = {}
        self._events: list[dict[str, Any]] = []
        self._event_seq = 0
        self.bus: Any = None  # app/live.py : chaque événement est aussi poussé en temps réel
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._poll_cursor: str | None = None
        self.poll_state: dict[str, Any] = {"enabled": False, "last_run": None, "last_error": None, "fetched": 0}
        self._replays: dict[str, dict[str, Any]] = {}
        self._matcher = investigator.correlator(search=lambda _a: {"items": []})
        self._recover()

    # ------------------------------------------------------------------ événements
    def publish(self, kind: str, **data: Any) -> None:
        with self._lock:
            # Compteur monotone : la numérotation ne doit pas reculer quand l'historique est tronqué.
            self._event_seq += 1
            event = {"seq": self._event_seq, "at": utcnow(), "type": kind, **data}
            self._events.append(event)
            if len(self._events) > 5000:
                self._events = self._events[-4000:]
        if self.bus is not None:
            topics = ["pipeline", "incidents"]
            if kind.startswith("ticket"):
                topics.append("tickets")
            if kind.startswith("alert"):
                topics.append("alerts")
            self.bus.publish(topics, source="pipeline", type=kind, event=event)

    def events(self, after: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            return [e for e in self._events if e["seq"] > after][:limit]

    @property
    def last_seq(self) -> int:
        with self._lock:
            return self._events[-1]["seq"] if self._events else 0

    # ------------------------------------------------------------------- ingestion
    def ingest(self, raw: dict[str, Any], *, source: str, created_by: str = "wazuh", scenario_id: str | None = None,
               batch: str | None = None) -> dict[str, Any]:
        """Enregistre l'alerte et la rattache à un incident. Lève AlertFormatError si elle est invalide."""
        row, created = self.queue.add(raw, source=source, created_by=created_by, scenario_id=scenario_id)
        out = {"alert_id": row["id"], "created": created, "incident_id": self.incident_of_alert(row["id"])}
        if not created or not self.settings.pipeline_enabled:
            return out
        self.publish("alert", alert_id=row["id"], level=row["level"], host=row["host"], rule_id=row["rule_id"],
                     description=row["description"], source=source)
        incident_id = self._assign(row, batch)
        out["incident_id"] = incident_id
        return out

    def incident_of_alert(self, alert_id: str) -> str | None:
        with self.engine.connect() as conn:
            r = conn.execute(select(incident_alerts.c.incident_id).where(incident_alerts.c.alert_id == alert_id)).first()
        return r[0] if r else None

    def _assign(self, row: dict[str, Any], batch: str | None) -> str | None:
        item = normalize_alert(row["raw"])
        ents = entities_of(item)
        ts = parse_iso(row["timestamp"]) or datetime.now(timezone.utc)
        window = timedelta(minutes=self.settings.pipeline_window_min)
        with self._lock:
            target = None
            for inc in self._open_incidents(batch):
                first, last = parse_iso(inc["first_seen"]), parse_iso(inc["last_seen"])
                if first and last and not (first - window <= ts <= last + window):
                    continue
                ie = inc["entities"]
                if ((ents["host"] and ents["host"] in [h.lower() for h in ie.get("hosts", [])])
                        or ents["ips"] & set(ie.get("ips", [])) or ents["users"] & set(ie.get("users", []))):
                    target = inc
                    break
            if target is None:
                if row["level"] < self.settings.pipeline_min_level:
                    return None  # bruit : alerte conservée dans la file, sans incident
                target = self._create(row, item, batch)
            self._attach(target, row, item, ents, ts)
            return target["id"]

    def _open_incidents(self, batch: str | None) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            stmt = select(incidents_t).where(incidents_t.c.status != "closed")
            stmt = stmt.where(incidents_t.c.batch.is_(None) if batch is None else incidents_t.c.batch == batch)
            rows = conn.execute(stmt.order_by(incidents_t.c.updated_at.desc())).mappings().all()
        return [self._row(dict(r)) for r in rows]

    def _create(self, row: dict[str, Any], item: dict[str, Any], batch: str | None) -> dict[str, Any]:
        inc_id = f"INC-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3).upper()}"
        now = utcnow()
        with self.engine.begin() as conn:
            conn.execute(incidents_t.insert().values(
                id=inc_id, created_at=now, updated_at=now, status="collecting", title=row["description"][:300],
                batch=batch, max_level=row["level"], alert_count=0, first_seen=row["timestamp"],
                last_seen=row["timestamp"], entities_json=json.dumps({"hosts": [], "ips": [], "users": []}),
                rules_json="[]", mitre_json="[]", history_json="[]", pending_update=0))
        self._opened[inc_id] = self.clock()
        self.investigator.audit.append(investigation_id=None, actor="system", event_type="incident_opened",
                                       decision="collecting", reason=row["description"][:300],
                                       details={"incident_id": inc_id, "alert_id": row["id"], "level": row["level"]})
        self.publish("incident_opened", incident_id=inc_id, title=row["description"][:300], level=row["level"],
                     host=row["host"])
        return self.get(inc_id)  # type: ignore[return-value]

    def _attach(self, inc: dict[str, Any], row: dict[str, Any], item: dict[str, Any], ents: dict[str, Any],
                ts: datetime) -> None:
        with self.engine.begin() as conn:
            conn.execute(incident_alerts.insert().values(incident_id=inc["id"], alert_id=row["id"], added_at=utcnow()))
        e = inc["entities"]
        hosts = sorted(set(e.get("hosts", [])) | ({row["host"]} if row["host"] else set()))
        ips = sorted(set(e.get("ips", [])) | ents["ips"])
        users = sorted(set(e.get("users", [])) | ents["users"])
        rules = sorted(set(inc["rules"]) | ({row["rule_id"]} if row["rule_id"] else set()))
        mitre = sorted(set(inc["mitre"]) | set(row["mitre"]))
        first = min([x for x in (inc["first_seen"], row["timestamp"]) if x], default=None, key=lambda v: parse_iso(v) or ts)
        last = max([x for x in (inc["last_seen"], row["timestamp"]) if x], default=None, key=lambda v: parse_iso(v) or ts)
        values: dict[str, Any] = {
            "updated_at": utcnow(), "alert_count": inc["alert_count"] + 1, "max_level": max(inc["max_level"], row["level"]),
            "first_seen": first, "last_seen": last, "entities_json": json.dumps({"hosts": hosts, "ips": ips, "users": users}),
            "rules_json": json.dumps(rules), "mitre_json": json.dumps(mitre),
        }
        title, pattern = self._title(inc["id"], hosts)
        if title:
            values["title"], values["pattern"] = title, pattern
        elif row["level"] > inc["max_level"]:
            values["title"] = row["description"][:300]
        reopened = False
        if inc["status"] in {"investigated", "error"} and row["level"] >= self.settings.pipeline_min_level:
            values["status"], reopened = "collecting", True
            self._opened[inc["id"]] = self.clock()
        elif inc["status"] == "investigating":
            values["pending_update"] = 1
        with self.engine.begin() as conn:
            conn.execute(incidents_t.update().where(incidents_t.c.id == inc["id"]).values(**values))
        self._last_arrival[inc["id"]] = self.clock()
        self._opened.setdefault(inc["id"], self.clock())
        self._new_since[inc["id"]] = self._new_since.get(inc["id"], 0) + 1
        self.publish("alert_correlated", incident_id=inc["id"], alert_id=row["id"], alert_count=values["alert_count"],
                     reopened=reopened, title=values.get("title", inc["title"]))

    def _title(self, inc_id: str, hosts: list[str]) -> tuple[str | None, str | None]:
        """Titre parlant tiré des séquences reconnues (force brute -> connexion -> commandes…)."""
        items = []
        for a in self.alerts_of(inc_id):
            try:
                items.append(normalize_alert(a["raw"]))
            except AlertFormatError:
                continue
        if len(items) < 2:
            return None, None
        items.sort(key=lambda i: parse_iso(i.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
        try:
            patterns = self._matcher.match_patterns(items)
        except Exception:
            return None, None
        if not patterns:
            return None, None
        best = max(patterns, key=lambda p: p["completeness"])
        names = {"ssh_bruteforce_compromise": "Force brute SSH, connexion réussie puis activité suspecte",
                 "bruteforce_compromise": "Force brute, connexion réussie puis activité suspecte",
                 "bruteforce_attempt": "Tentative de force brute"}
        return names.get(best["id"], best["name"]), best["id"]

    # -------------------------------------------------------------- planification
    def tick(self) -> list[str]:
        """Lance l'investigation des incidents dont la période de regroupement est terminée."""
        launched = []
        now = self.clock()
        with self._lock:
            active_runs = sum(1 for i in self.list(status="investigating", limit=1000))
            for inc in self.list(status="collecting", limit=1000):
                if active_runs >= max(1, self.settings.pipeline_max_parallel):
                    break
                last = self._last_arrival.get(inc["id"], now)
                opened = self._opened.get(inc["id"], now)
                quiet = 10 if inc["max_level"] >= self.settings.pipeline_urgent_level else self.settings.pipeline_quiet_s
                quiet = min(quiet, self.settings.pipeline_quiet_s)
                if now - last >= quiet or now - opened >= self.settings.pipeline_max_hold_s:
                    if self._launch(inc):
                        launched.append(inc["id"])
                        active_runs += 1
        return launched

    def investigate_now(self, incident_id: str, analyst_id: str) -> bool:
        inc = self.get(incident_id)
        if inc is None or inc["status"] == "investigating":
            return False
        with self.engine.begin() as conn:
            conn.execute(incidents_t.update().where(incidents_t.c.id == incident_id).values(status="collecting"))
        self.investigator.audit.append(investigation_id=None, actor=f"analyst:{analyst_id}", event_type="incident_reinvestigate",
                                       decision="requested", reason="investigation relancée par l'analyste",
                                       details={"incident_id": incident_id})
        return self._launch(self.get(incident_id))  # type: ignore[arg-type]

    def context_of(self, inc: dict[str, Any], alerts: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "id": inc["id"], "title": inc["title"], "alert_count": len(alerts), "max_level": inc["max_level"],
            "first_seen": inc["first_seen"], "last_seen": inc["last_seen"], "entities": inc["entities"],
            "rules": inc["rules"], "mitre": inc["mitre"], "pattern": inc.get("pattern"),
            "alerts": [{"timestamp": a["timestamp"], "rule_id": a["rule_id"], "level": a["level"], "host": a["host"],
                        "description": a["description"]} for a in alerts[:40]],
        }

    def _launch(self, inc: dict[str, Any]) -> bool:
        alerts = self.alerts_of(inc["id"])
        if not alerts:
            return False
        seed = max(alerts, key=lambda a: (a["level"], a["timestamp"] or ""))
        scenario = None
        if self.settings.backend == "simulation" and seed.get("scenario_id"):
            from connectors.simulation import load_scenario

            try:
                scenario = load_scenario(seed["scenario_id"])
            except FileNotFoundError:
                scenario = None
        try:
            run = self.manager.start(seed["raw"], analyst_id=self.settings.webhook_analyst,
                                     autonomy_level=self.settings.pipeline_autonomy,
                                     scenario=scenario,
                                     metadata_extra={"alert_id": seed["id"], "incident_id": inc["id"], "trigger": "pipeline",
                                                     "incident": self.context_of(inc, alerts)})
        except Exception as exc:
            self._set(inc["id"], status="error", summary=f"Démarrage de l'investigation impossible : {exc}"[:1000])
            self.publish("incident_error", incident_id=inc["id"], error=str(exc)[:300])
            return False
        history = inc["history"] + [{"investigation_id": run.investigation_id, "started_at": utcnow(),
                                     "alerts": len(alerts), "seed_alert": seed["id"]}]
        self._set(inc["id"], status="investigating", investigation_id=run.investigation_id, pending_update=0,
                  history_json=json.dumps(history))
        for a in alerts:
            if a["status"] in {"new", "investigated"}:
                self.queue.link(a["id"], run.investigation_id)
        self.investigator.audit.append(investigation_id=run.investigation_id, actor="system",
                                       event_type="incident_investigation", decision="started",
                                       reason=f"incident {inc['id']} : {len(alerts)} alerte(s) corrélée(s)",
                                       details={"incident_id": inc["id"], "seed_alert": seed["id"]})
        self.publish("investigation_started", incident_id=inc["id"], investigation_id=run.investigation_id,
                     alerts=len(alerts))
        return True

    def on_run_finished(self, run: Any) -> None:
        """Rappel de RunManager : met à jour l'incident et ouvre (ou complète) son ticket."""
        inc = self.by_investigation(run.investigation_id)
        if inc is None:
            return
        report = (self.investigator.store.get_report(run.investigation_id) or {}).get("report") or {}
        risk = report.get("risk") or {}
        values: dict[str, Any] = {
            "status": "investigated" if run.status in {"completed", "stopped"} else "error",
            "verdict": report.get("verdict"), "severity": report.get("severity"),
            "confidence": report.get("confidence"), "risk_score": risk.get("score"),
            "summary": report.get("summary") or (run.error or "")[:1000],
        }
        history = inc["history"]
        if history:
            history[-1].update({"finished_at": utcnow(), "status": run.status, "verdict": report.get("verdict")})
            values["history_json"] = json.dumps(history)
        rerun = bool(inc.get("pending_update"))
        if rerun:
            values["status"] = "collecting"
            self._opened[inc["id"]] = self.clock()
            self._last_arrival[inc["id"]] = self.clock()
        self._set(inc["id"], **values)
        self.publish("investigation_finished", incident_id=inc["id"], investigation_id=run.investigation_id,
                     status=run.status, verdict=report.get("verdict"), risk=risk.get("score"))
        if run.status == "error" and not report:
            return
        inc = self.get(inc["id"])
        new_alerts = self._new_since.pop(inc["id"], 0)  # type: ignore[index]
        try:
            ticket = self.tickets.open_or_update(inc, report, self.alerts_of(inc["id"]), self.settings.soc_app_url,  # type: ignore[index]
                                                 new_alerts=new_alerts)
        except Exception as exc:  # le ticket ne doit jamais faire échouer la chaîne
            self.publish("ticket_error", incident_id=inc["id"], error=str(exc)[:300])  # type: ignore[index]
            return
        self.investigator.audit.append(investigation_id=run.investigation_id, actor="system", event_type="ticket",
                                       decision=ticket["sync_state"], reason=ticket["title"][:300],
                                       details={"incident_id": ticket["incident_id"], "ticket_id": ticket["id"],
                                                "provider": ticket["provider"], "external_id": ticket.get("external_id")})
        self.publish("ticket", incident_id=ticket["incident_id"], ticket_id=ticket["id"], provider=ticket["provider"],
                     external_id=ticket.get("external_id"), url=ticket.get("url"), sync_state=ticket["sync_state"])

    def close(self, incident_id: str, analyst_id: str, reason: str) -> bool:
        inc = self.get(incident_id)
        if inc is None or inc["status"] in ACTIVE:
            return False
        self._set(incident_id, status="closed", closed_by=analyst_id)
        self.investigator.audit.append(investigation_id=None, actor=f"analyst:{analyst_id}", event_type="incident_closed",
                                       decision="closed", reason=reason[:500], details={"incident_id": incident_id})
        self.publish("incident_closed", incident_id=incident_id, analyst_id=analyst_id)
        return True

    # --------------------------------------------------------------------- lecture
    def _set(self, incident_id: str, **values: Any) -> None:
        values["updated_at"] = utcnow()
        with self.engine.begin() as conn:
            conn.execute(incidents_t.update().where(incidents_t.c.id == incident_id).values(**values))

    def _row(self, r: dict[str, Any]) -> dict[str, Any]:
        r["entities"] = _loads(r.pop("entities_json"), {})
        r["rules"] = _loads(r.pop("rules_json"), [])
        r["mitre"] = _loads(r.pop("mitre_json"), [])
        r["history"] = _loads(r.pop("history_json"), [])
        r["status_label"] = STATUS_LABELS.get(r["status"], r["status"])
        return r

    def get(self, incident_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            r = conn.execute(select(incidents_t).where(incidents_t.c.id == incident_id)).mappings().first()
        return self._row(dict(r)) if r else None

    def by_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            r = conn.execute(select(incidents_t).where(incidents_t.c.investigation_id == investigation_id)).mappings().first()
        return self._row(dict(r)) if r else None

    def list(self, status: str | None = None, limit: int = 300) -> list[dict[str, Any]]:
        stmt = select(incidents_t).order_by(incidents_t.c.updated_at.desc()).limit(limit)
        if status:
            stmt = stmt.where(incidents_t.c.status == status)
        with self.engine.connect() as conn:
            return [self._row(dict(r)) for r in conn.execute(stmt).mappings().all()]

    def alerts_of(self, incident_id: str) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            ids = [r[0] for r in conn.execute(select(incident_alerts.c.alert_id)
                                              .where(incident_alerts.c.incident_id == incident_id))]
        rows = [a for a in (self.queue.get(i) for i in ids) if a]
        return sorted(rows, key=lambda a: a["timestamp"] or "")

    def stats(self) -> dict[str, Any]:
        items = self.list(limit=100_000)
        by_status: dict[str, int] = {}
        by_verdict: dict[str, int] = {}
        for i in items:
            by_status[i["status"]] = by_status.get(i["status"], 0) + 1
            if i.get("verdict"):
                by_verdict[i["verdict"]] = by_verdict.get(i["verdict"], 0) + 1
        return {"total": len(items), "by_status": by_status, "by_verdict": by_verdict,
                "open": sum(1 for i in items if i["status"] != "closed")}

    def config(self) -> dict[str, Any]:
        s = self.settings
        return {"enabled": s.pipeline_enabled, "min_level": s.pipeline_min_level, "window_min": s.pipeline_window_min,
                "quiet_s": s.pipeline_quiet_s, "max_hold_s": s.pipeline_max_hold_s, "urgent_level": s.pipeline_urgent_level,
                "max_parallel": s.pipeline_max_parallel, "autonomy": s.pipeline_autonomy, "ticketing": self.tickets.provider_name,
                "backend": s.backend, "llm": s.effective_llm, "poll": self.poll_state,
                "replays": list(self._replays.values())[-5:]}

    # -------------------------------------------------------------------- reprise
    def _recover(self) -> None:
        """Au redémarrage : les incidents interrompus sont repris (investigation relancée)."""
        now = self.clock()
        for inc in self.list(limit=10_000):
            if inc["status"] == "investigating":
                self._set(inc["id"], status="collecting", pending_update=0)
            if inc["status"] in ACTIVE:
                self._opened[inc["id"]] = now
                self._last_arrival[inc["id"]] = now

    # ---------------------------------------------------------------- démo : rejeu
    def replay(self, scenario_id: str, *, speed: float = 20.0, analyst_id: str = "system") -> dict[str, Any]:
        """Rejoue les alertes d'un scénario du laboratoire comme si Wazuh les envoyait en direct."""
        from connectors.simulation import load_scenario

        scenario = load_scenario(scenario_id)
        docs = [d for d in scenario.get("logs", []) if (d.get("_source", d)).get("rule")]
        docs.sort(key=lambda d: str((d.get("_source", d)).get("timestamp") or ""))
        batch = f"replay-{scenario['id']}-{secrets.token_hex(2)}"
        info = {"batch": batch, "scenario": scenario["id"], "total": len(docs), "sent": 0, "status": "running",
                "started_at": utcnow(), "by": analyst_id}
        self._replays[batch] = info
        self.publish("replay_started", batch=batch, scenario=scenario["id"], total=len(docs))

        def run() -> None:
            prev = None
            for d in docs:
                if self._stop.is_set():
                    break
                src = d.get("_source", d)
                cur = parse_iso(src.get("timestamp"))
                if prev and cur and speed > 0:
                    time.sleep(min(max((cur - prev).total_seconds() / speed, 0.05), 1.5))
                prev = cur or prev
                raw = json.loads(json.dumps(d))
                ref = raw.get("_id") or (raw.get("_source") or {}).get("id") or secrets.token_hex(4)
                raw["_id"] = f"{ref}~{batch[-4:]}"
                try:
                    self.ingest(raw, source="replay", created_by=analyst_id, scenario_id=scenario["id"], batch=batch)
                except (AlertFormatError, ValueError):
                    pass
                info["sent"] += 1
            info["status"] = "done"
            self.publish("replay_done", batch=batch, scenario=scenario["id"], sent=info["sent"])

        threading.Thread(target=run, name=f"replay-{batch}", daemon=True).start()
        return info

    # ------------------------------------------------------------------ boucles
    def poll_once(self) -> dict[str, Any]:
        """BACKEND=live : lit les nouvelles alertes de wazuh-alerts-* (complète le webhook)."""
        siem = self.investigator.siem()
        hours = 1 if self._poll_cursor is None else 2
        docs = siem.recent_alerts(level_min=0, hours=hours, limit=500)
        added = 0
        for d in sorted(docs, key=lambda x: str((x.get("_source", x)).get("timestamp") or "")):
            try:
                added += int(self.ingest(d, source="wazuh_poll", created_by="wazuh")["created"])
            except (AlertFormatError, ValueError):
                continue
        self._poll_cursor = utcnow()
        self.poll_state.update({"last_run": self._poll_cursor, "last_error": None, "fetched": len(docs), "added": added})
        return {"fetched": len(docs), "added": added}

    def start(self) -> None:
        if not self.settings.pipeline_enabled or self._threads:
            return

        def scheduler() -> None:
            last_sync = 0.0
            while not self._stop.wait(2.0):
                try:
                    self.tick()
                except Exception as exc:  # pragma: no cover - la boucle ne doit jamais s'arrêter
                    self.publish("pipeline_error", error=str(exc)[:300])
                if self.clock() - last_sync > 120:
                    last_sync = self.clock()
                    try:
                        if self.tickets.sync_pending():
                            self.publish("tickets_synced")
                    except Exception:  # pragma: no cover
                        pass

        self._threads.append(threading.Thread(target=scheduler, name="incident-scheduler", daemon=True))
        if self.settings.backend == "live" and self.settings.pipeline_poll_s > 0:
            self.poll_state["enabled"] = True

            def poller() -> None:
                while not self._stop.is_set():
                    try:
                        self.poll_once()
                    except Exception as exc:
                        self.poll_state.update({"last_run": utcnow(), "last_error": str(exc)[:300]})
                    self._stop.wait(self.settings.pipeline_poll_s)

            self._threads.append(threading.Thread(target=poller, name="wazuh-poller", daemon=True))
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()
