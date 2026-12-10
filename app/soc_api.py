"""Routes de la chaîne automatique : incidents, flux temps réel, rejeu de démonstration et tickets SOC."""

from __future__ import annotations

from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.ticketing import STATUS_LABELS
from gateway.policy import AnalystIdentity


class ReplayBody(BaseModel):
    scenario_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,32}$")
    speed: float = Field(default=20.0, ge=0, le=10_000)


class ReasonBody(BaseModel):
    reason: str = Field(default="", max_length=500)


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class TicketStatusBody(BaseModel):
    status: Literal["new", "assigned", "planned", "waiting", "solved", "closed"]


def register_soc_routes(api: APIRouter, *, settings: Any, investigator: Any, pipeline: Any, tickets: Any,
                        manager: Any, current_analyst: Callable[..., AnalystIdentity],
                        require_actor: Callable[[AnalystIdentity], None]) -> None:

    def incident_view(inc: dict[str, Any], *, full: bool = False) -> dict[str, Any]:
        out = dict(inc)
        ticket = tickets.for_incident(inc["id"])
        out["ticket"] = None if ticket is None else {
            k: ticket.get(k) for k in ("id", "provider", "external_id", "url", "status", "status_label", "priority",
                                       "sync_state", "sync_error", "title", "created_at", "updated_at")}
        run = manager.get(inc["investigation_id"]) if inc.get("investigation_id") else None
        out["run"] = None if run is None else {"status": run.status, "steps": run.usage.snapshot().get("steps"),
                                                "tool_calls": run.usage.snapshot().get("total_calls")}
        if full:
            out["alerts"] = [{k: a.get(k) for k in ("id", "timestamp", "rule_id", "level", "description", "host",
                                                     "agent_ip", "mitre", "source", "status")}
                             for a in pipeline.alerts_of(inc["id"])]
            rep = investigator.store.get_report(inc["investigation_id"]) if inc.get("investigation_id") else None
            out["report"] = (rep or {}).get("report")
            out["ticket_full"] = ticket
        return out

    # ------------------------------------------------------------ incidents
    @api.get("/incidents")
    def list_incidents(status_: str | None = Query(None, alias="status"), limit: int = Query(300, ge=1, le=2000),
                       _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        return [incident_view(i) for i in pipeline.list(status=status_, limit=limit)]

    @api.get("/incidents/{incident_id}")
    def get_incident(incident_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        inc = pipeline.get(incident_id)
        if inc is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident inconnu")
        return incident_view(inc, full=True)

    @api.post("/incidents/{incident_id}/investigate", status_code=status.HTTP_202_ACCEPTED)
    def reinvestigate(incident_id: str, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        if not pipeline.investigate_now(incident_id, analyst.analyst_id):
            raise HTTPException(status.HTTP_409_CONFLICT, "incident inconnu ou investigation déjà en cours")
        return incident_view(pipeline.get(incident_id))

    @api.post("/incidents/{incident_id}/close")
    def close_incident(incident_id: str, body: ReasonBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        if not pipeline.close(incident_id, analyst.analyst_id, body.reason):
            raise HTTPException(status.HTTP_409_CONFLICT, "incident inconnu ou encore en cours de traitement")
        return incident_view(pipeline.get(incident_id))

    # -------------------------------------------------------------- chaîne
    @api.get("/pipeline")
    def pipeline_state(_: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        return {"config": pipeline.config(), "incidents": pipeline.stats(), "last_seq": pipeline.last_seq,
                "tickets": {"provider": tickets.provider_name, "total": len(tickets.list(limit=100_000))}}

    @api.get("/pipeline/events")
    def pipeline_events(after: int = Query(0, ge=0), _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        return pipeline.events(after)

    @api.post("/pipeline/replay", status_code=status.HTTP_202_ACCEPTED)
    def replay(body: ReplayBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        if settings.backend != "simulation":
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "rejeu disponible avec BACKEND=simulation")
        try:
            info = pipeline.replay(body.scenario_id, speed=body.speed, analyst_id=analyst.analyst_id)
        except FileNotFoundError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="pipeline_replay",
                                  decision="started", reason=f"rejeu du scénario {body.scenario_id}", details=info)
        return info

    @api.post("/pipeline/poll")
    def poll(analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        if settings.backend != "live":
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "lecture de Wazuh disponible avec BACKEND=live")
        try:
            return pipeline.poll_once()
        except Exception as exc:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Wazuh injoignable : {exc}") from exc

    # ------------------------------------------------------------- tickets
    @api.get("/tickets")
    def list_tickets(status_: str | None = Query(None, alias="status"),
                     _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        out = []
        for t in tickets.list(status=status_):
            inc = pipeline.get(t["incident_id"]) or {}
            out.append({**{k: v for k, v in t.items() if k != "content"},
                        "incident": {k: inc.get(k) for k in ("id", "title", "status", "verdict", "severity", "risk_score",
                                                             "alert_count", "max_level", "entities")}})
        return out

    @api.get("/tickets/{ticket_id}")
    def get_ticket(ticket_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        t = tickets.get(ticket_id)
        if t is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "ticket inconnu")
        return t

    @api.post("/tickets/{ticket_id}/notes")
    def add_note(ticket_id: str, body: NoteBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        t = tickets.add_note(ticket_id, analyst.analyst_id, body.text)
        if t is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "ticket inconnu")
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="ticket_note", decision="added",
                                  reason=body.text[:300], details={"ticket_id": ticket_id})
        return t

    @api.post("/tickets/{ticket_id}/status")
    def set_status(ticket_id: str, body: TicketStatusBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        if tickets.provider_name != "internal":
            raise HTTPException(status.HTTP_409_CONFLICT, "le statut se change dans GLPI (synchronisé automatiquement)")
        t = tickets.set_status(ticket_id, body.status)
        if t is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "ticket inconnu")
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="ticket_status",
                                  decision=body.status, reason=STATUS_LABELS[body.status], details={"ticket_id": ticket_id})
        return t

    @api.post("/tickets/sync")
    def sync_tickets(analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        return {"updated": tickets.sync_pending(), "provider": tickets.provider_name}
