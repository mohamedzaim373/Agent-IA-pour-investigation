"""Temps réel : bus d'événements du service et flux Server-Sent Events (GET /api/stream).

Chaque changement d'état (entrée d'audit, événement de la chaîne automatique, étape d'une investigation,
campagne d'évaluation, indexation de la base de connaissances) est publié sur le bus. Le navigateur garde
une seule connexion ouverte et rafraîchit uniquement ce qui a changé : aucune interrogation périodique.

Les événements ne transportent que des identifiants et des types : le contenu est relu par l'interface
sur les routes habituelles, qui appliquent les droits de l'analyste (rôles, périmètre de l'audit).
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections import deque
from typing import Any, AsyncIterator, Callable

from evidence.db import utcnow

# Types d'audit → sujets que l'interface doit rafraîchir
_AUDIT_TOPICS: list[tuple[tuple[str, ...], tuple[str, ...]]] = [
    (("alert_received", "alerts_sync", "alert_dismissed", "alert_correlation"), ("alerts",)),
    (("approval_request", "approval_decision"), ("approvals", "investigation")),
    (("ticket", "ticket_note", "ticket_status"), ("tickets", "incidents")),
    (("incident_opened", "incident_investigation", "incident_reinvestigate", "incident_closed", "pipeline_replay"),
     ("incidents", "pipeline")),
    (("kb_reindex",), ("kb",)),
]
_INVESTIGATION_EVENTS = {
    "run_start", "run_end", "run_error", "tool_call", "tool_denied", "tool_error", "plan", "qualification",
    "report_validation", "llm_call", "llm_error", "injection_detected", "manual_stop", "analyst_directive",
    "autonomy_capped",
}


def audit_topics(event_type: str, investigation_id: str | None) -> list[str]:
    topics = ["audit"]
    for types, extra in _AUDIT_TOPICS:
        if event_type in types:
            topics.extend(extra)
    if event_type in _INVESTIGATION_EVENTS or (investigation_id and "investigation" not in topics):
        topics.append("investigation")
    if event_type in {"run_start", "run_end", "run_error"}:
        topics.extend(["alerts", "stats"])
    return sorted(set(topics))


class EventBus:
    """File d'événements numérotés, partagée par les fils d'exécution du service."""

    def __init__(self, size: int = 5000):
        self._events: deque[dict[str, Any]] = deque(maxlen=size)
        self._seq = 0
        self._cond = threading.Condition()

    @property
    def seq(self) -> int:
        return self._seq

    def publish(self, topics: list[str] | str, **data: Any) -> int:
        topics = [topics] if isinstance(topics, str) else list(topics)
        with self._cond:
            self._seq += 1
            self._events.append({"seq": self._seq, "at": utcnow(), "topics": topics, **data})
            self._cond.notify_all()
            return self._seq

    def since(self, after: int, limit: int = 500) -> list[dict[str, Any]]:
        with self._cond:
            return [e for e in self._events if e["seq"] > after][:limit]

    def wait(self, after: int, timeout: float) -> list[dict[str, Any]]:
        with self._cond:
            self._cond.wait_for(lambda: self._seq > after, timeout=timeout)
            return [e for e in self._events if e["seq"] > after][:500]

    def oldest(self) -> int:
        with self._cond:
            return self._events[0]["seq"] if self._events else self._seq + 1


def audit_listener(bus: EventBus) -> Callable[[dict[str, Any]], None]:
    def on_entry(row: dict[str, Any]) -> None:
        inv = row.get("investigation_id")
        bus.publish(audit_topics(row.get("event_type", ""), inv), source="audit", type=row.get("event_type"),
                    investigation_id=inv, audit_seq=row.get("seq"))
    return on_entry


async def sse_stream(bus: EventBus, after: int, *, is_disconnected: Callable[[], Any],
                     max_age_s: float = 240, heartbeat_s: float = 5) -> AsyncIterator[str]:
    """Flux SSE. La connexion est fermée après `max_age_s` : le navigateur se reconnecte aussitôt, ce qui
    fait revalider la session (jeton Keycloak de 5 minutes) sans perte d'événement (`after`)."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    if after > bus.seq:  # service redémarré : numérotation repartie de zéro
        after = 0
    if after and after < bus.oldest() - 1:
        yield f"event: resync\ndata: {json.dumps({'seq': bus.seq})}\n\n"
        after = bus.seq
    yield f"event: hello\ndata: {json.dumps({'seq': bus.seq, 'at': utcnow()})}\n\n"
    if not after:
        after = bus.seq
    while loop.time() - started < max_age_s:
        events = await asyncio.to_thread(bus.wait, after, heartbeat_s)
        if await is_disconnected():
            return
        if not events:
            yield ": ping\n\n"
            continue
        for e in events:
            after = e["seq"]
            yield f"id: {e['seq']}\nevent: change\ndata: {json.dumps(e, ensure_ascii=False, default=str)}\n\n"
    yield "event: bye\ndata: {}\n\n"
