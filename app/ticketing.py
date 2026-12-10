"""Tickets SOC : un ticket par incident investigué.

Chaque incident investigué automatiquement donne un ticket qui reprend le verdict de l'agent, le risque,
la chronologie, les techniques ATT&CK, les indicateurs et les actions recommandées (jamais exécutées :
l'analyste décide). Le ticket est toujours conservé localement (table `tickets`) ; quand GLPI est configuré
(TICKETING=glpi), il est aussi créé dans GLPI par son API REST, puis complété par des suivis à chaque
nouvelle investigation de l'incident. Si GLPI est injoignable, le ticket reste « en attente » et la création
est retentée automatiquement.

API REST de GLPI (v1, apirest.php) utilisée :
    GET  /initSession            (en-têtes App-Token + Authorization: user_token …)  -> session_token
    POST /Ticket                 {"input": {...}}                                     -> {"id": …}
    POST /Ticket/{id}/ITILFollowup {"input": {"itemtype": "Ticket", "items_id": id, "content": …}}
    GET  /Ticket/{id}            -> statut (1 nouveau … 6 clos)
    GET  /killSession
"""

from __future__ import annotations

import html
import json
import secrets
import threading
from datetime import datetime, timezone
from typing import Any, Protocol

import requests
from sqlalchemy import select

from evidence.db import get_engine, tickets as tickets_t, utcnow

GLPI_STATUS = {1: "new", 2: "assigned", 3: "planned", 4: "waiting", 5: "solved", 6: "closed"}
STATUS_LABELS = {"new": "Nouveau", "assigned": "En cours (attribué)", "planned": "En cours (planifié)",
                 "waiting": "En attente", "solved": "Résolu", "closed": "Clos"}
VERDICT_LABELS = {"true_positive": "Vrai positif", "false_positive": "Faux positif",
                  "needs_investigation": "À approfondir"}
SEVERITY_LABELS = {"low": "Faible", "medium": "Moyenne", "high": "Élevée", "critical": "Critique"}


class TicketingError(Exception):
    pass


# ----------------------------------------------------------------------- contenu
def priority_of(severity: str | None, verdict: str | None, risk_score: int | None = None) -> int:
    """Priorité GLPI (1 très basse … 5 très haute, 6 majeure)."""
    if verdict == "false_positive":
        return 2
    base = {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(severity or "", 3)
    if verdict == "true_positive" and (risk_score or 0) >= 85:
        return 6 if base >= 5 else base + 1
    return base


def _e(v: Any) -> str:
    return html.escape(str(v if v is not None else ""))


def build_ticket(incident: dict[str, Any], report: dict[str, Any] | None, alerts: list[dict[str, Any]],
                 app_url: str) -> dict[str, Any]:
    """Titre, contenu HTML (GLPI) et priorité du ticket d'un incident."""
    report = report or {}
    verdict = report.get("verdict") or incident.get("verdict")
    severity = report.get("severity") or incident.get("severity")
    risk = report.get("risk") or {}
    ents = incident.get("entities") or {}
    hosts = ", ".join(ents.get("hosts") or []) or "hôte inconnu"
    title = f"[SOC][{SEVERITY_LABELS.get(severity or '', 'À qualifier')}] {incident['title']} — {hosts}"
    if verdict:
        title += f" ({VERDICT_LABELS.get(verdict, verdict)})"
    link = f"{app_url.rstrip('/')}/incidents/{incident['id']}"

    parts = [
        f"<h2>Incident {_e(incident['id'])} — {_e(incident['title'])}</h2>",
        "<p><b>Ticket ouvert automatiquement</b> par l'agent IA d'investigation après corrélation des alertes Wazuh. "
        "Les actions recommandées ne sont pas exécutées : elles attendent la décision d'un analyste.</p>",
        "<table border='1' cellpadding='4'>",
        f"<tr><td><b>Verdict de l'agent</b></td><td>{_e(VERDICT_LABELS.get(verdict or '', 'en cours'))}</td></tr>",
        f"<tr><td><b>Gravité</b></td><td>{_e(SEVERITY_LABELS.get(severity or '', '-'))}</td></tr>",
        f"<tr><td><b>Confiance</b></td><td>{_e(round(float(report.get('confidence') or 0) * 100))} %</td></tr>",
        f"<tr><td><b>Risque</b></td><td>{_e(risk.get('score', '-'))}/100 ({_e(risk.get('level', '-'))})</td></tr>",
        f"<tr><td><b>Alertes corrélées</b></td><td>{_e(incident.get('alert_count'))} "
        f"(niveau max {_e(incident.get('max_level'))})</td></tr>",
        f"<tr><td><b>Période</b></td><td>{_e(incident.get('first_seen'))} → {_e(incident.get('last_seen'))}</td></tr>",
        f"<tr><td><b>Hôtes</b></td><td>{_e(hosts)}</td></tr>",
        f"<tr><td><b>Adresses IP</b></td><td>{_e(', '.join(ents.get('ips') or []) or '-')}</td></tr>",
        f"<tr><td><b>Comptes</b></td><td>{_e(', '.join(ents.get('users') or []) or '-')}</td></tr>",
        f"<tr><td><b>Tableau de bord</b></td><td><a href='{_e(link)}'>{_e(link)}</a></td></tr>",
        "</table>",
    ]
    if report.get("summary"):
        parts += ["<h3>Synthèse</h3>", f"<p>{_e(report['summary'])}</p>"]
    if risk.get("factors"):
        parts += ["<h3>Facteurs de risque</h3><ul>"] + [f"<li>{_e(f)}</li>" for f in risk["factors"][:8]] + ["</ul>"]
    corr = report.get("correlation") or {}
    if corr.get("conclusion"):
        parts += ["<h3>Corrélation</h3>", f"<p>{_e(corr['conclusion'])}</p>"]
    techniques = report.get("techniques") or []
    if techniques:
        parts += ["<h3>Techniques MITRE ATT&amp;CK</h3><ul>"]
        parts += [f"<li><b>{_e(t.get('technique_id'))}</b> {_e(t.get('name'))} — {_e(', '.join(t.get('tactics') or []))}"
                  f" (confiance {_e(round(float(t.get('confidence') or 0) * 100))} %)</li>" for t in techniques[:12]]
        parts += ["</ul>"]
    timeline = report.get("timeline") or []
    if timeline:
        parts += ["<h3>Chronologie</h3><ol>"]
        parts += [f"<li>{_e(e.get('timestamp'))} — {_e(e.get('host') or '')} : {_e(e.get('description'))}</li>"
                  for e in timeline[:20]]
        parts += ["</ol>"]
    iocs = [i for i in report.get("iocs") or [] if i.get("verdict") in {"malicious", "suspicious"}]
    if iocs:
        parts += ["<h3>Indicateurs de compromission</h3><ul>"]
        parts += [f"<li>{_e(i.get('type'))} <code>{_e(i.get('value'))}</code> : {_e(i.get('verdict'))}"
                  f" ({_e(', '.join(i.get('sources') or []))})</li>" for i in iocs[:15]]
        parts += ["</ul>"]
    if report.get("recommendations"):
        parts += ["<h3>Actions recommandées (à valider par un analyste)</h3><ol>"]
        parts += [f"<li>{_e(r)}</li>" for r in report["recommendations"][:10]] + ["</ol>"]
    if report.get("investigation_steps"):
        parts += ["<h3>Étapes d'investigation suggérées</h3><ol>"]
        parts += [f"<li>{_e(r)}</li>" for r in report["investigation_steps"][:8]] + ["</ol>"]
    parts += ["<h3>Alertes Wazuh</h3><table border='1' cellpadding='3'>",
              "<tr><th>Horodatage</th><th>Règle</th><th>Niveau</th><th>Hôte</th><th>Description</th></tr>"]
    for a in alerts[:25]:
        parts.append(f"<tr><td>{_e(a.get('timestamp'))}</td><td>{_e(a.get('rule_id'))}</td><td>{_e(a.get('level'))}</td>"
                     f"<td>{_e(a.get('host'))}</td><td>{_e(a.get('description'))}</td></tr>")
    parts.append("</table>")
    if len(alerts) > 25:
        parts.append(f"<p>… et {len(alerts) - 25} autres alertes (voir le tableau de bord).</p>")
    if report.get("limitations"):
        parts += ["<h3>Limites</h3><ul>"] + [f"<li>{_e(x)}</li>" for x in report["limitations"][:5]] + ["</ul>"]
    return {"title": title[:250], "content": "\n".join(parts),
            "priority": priority_of(severity, verdict, risk.get("score"))}


def build_followup(incident: dict[str, Any], report: dict[str, Any] | None, new_alerts: int) -> str:
    report = report or {}
    verdict = VERDICT_LABELS.get(report.get("verdict") or "", "en cours")
    risk = (report.get("risk") or {}).get("score", "-")
    return (f"<p><b>Mise à jour automatique de l'incident {_e(incident['id'])}</b> : {new_alerts} nouvelle(s) "
            f"alerte(s) corrélée(s), {incident.get('alert_count')} au total. Nouvelle investigation : verdict "
            f"<b>{_e(verdict)}</b>, risque {_e(risk)}/100.</p><p>{_e(report.get('summary') or '')}</p>")


# ---------------------------------------------------------------------- fournisseurs
class TicketProvider(Protocol):
    name: str

    def create(self, title: str, content: str, priority: int) -> dict[str, Any]: ...
    def add_followup(self, external_id: str, content: str) -> None: ...
    def status(self, external_id: str) -> str | None: ...


class InternalProvider:
    """Tickets gérés dans l'application (aucun outil externe)."""

    name = "internal"

    def create(self, title: str, content: str, priority: int) -> dict[str, Any]:
        return {"external_id": None, "url": None}

    def add_followup(self, external_id: str, content: str) -> None:
        return None

    def status(self, external_id: str) -> str | None:
        return None

    def ping(self) -> dict[str, Any]:
        return {"provider": "internal"}


class GLPIProvider:
    name = "glpi"

    def __init__(self, url: str, app_token: str, user_token: str, *, verify_tls: bool = True, entity_id: int = 0,
                 category_id: int = 0, group_id: int = 0, timeout: float = 15,
                 session: requests.Session | None = None):
        if not url or not user_token:
            raise TicketingError("TICKETING=glpi : GLPI_URL et GLPI_USER_TOKEN sont requis")
        base = url.rstrip("/")
        if base.endswith("/apirest.php"):
            base = base[: -len("/apirest.php")]
        self.base = base
        self.api = f"{base}/apirest.php"
        self.app_token = app_token
        self.user_token = user_token
        self.verify = verify_tls
        self.entity_id, self.category_id, self.group_id = entity_id, category_id, group_id
        self.timeout = timeout
        self.http = session or requests.Session()
        self._lock = threading.Lock()

    def _headers(self, session_token: str | None = None) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.app_token:
            h["App-Token"] = self.app_token
        if session_token:
            h["Session-Token"] = session_token
        else:
            h["Authorization"] = f"user_token {self.user_token}"
        return h

    def _call(self, method: str, path: str, session_token: str | None = None, body: Any = None) -> Any:
        try:
            resp = self.http.request(method, f"{self.api}/{path.lstrip('/')}", headers=self._headers(session_token),
                                     json=body, timeout=self.timeout, verify=self.verify)
        except requests.RequestException as exc:
            raise TicketingError(f"GLPI injoignable : {exc}") from exc
        if resp.status_code >= 400:
            raise TicketingError(f"GLPI a refusé {method} {path} (HTTP {resp.status_code}) : {resp.text[:300]}")
        try:
            return resp.json() if resp.content else None
        except ValueError:
            return None

    def _session(self):
        outer = self

        class _S:
            def __enter__(self_inner):
                data = outer._call("GET", "initSession")
                token = (data or {}).get("session_token")
                if not token:
                    raise TicketingError("GLPI : session refusée (vérifier GLPI_APP_TOKEN et GLPI_USER_TOKEN)")
                self_inner.token = token
                return token

            def __exit__(self_inner, *exc):
                try:
                    outer._call("GET", "killSession", self_inner.token)
                except TicketingError:
                    pass
                return False

        return _S()

    def create(self, title: str, content: str, priority: int) -> dict[str, Any]:
        level = min(priority, 5)
        ticket: dict[str, Any] = {"name": title, "content": content, "type": 1, "status": 1,
                                  "urgency": level, "impact": level, "priority": priority}
        if self.entity_id:
            ticket["entities_id"] = self.entity_id
        if self.category_id:
            ticket["itilcategories_id"] = self.category_id
        if self.group_id:
            ticket["_groups_id_assign"] = self.group_id
        with self._lock, self._session() as token:
            data = self._call("POST", "Ticket", token, {"input": ticket})
        ticket_id = (data or {}).get("id") if isinstance(data, dict) else None
        if not ticket_id:
            raise TicketingError(f"GLPI : réponse inattendue à la création du ticket : {str(data)[:200]}")
        return {"external_id": str(ticket_id), "url": f"{self.base}/front/ticket.form.php?id={ticket_id}"}

    def add_followup(self, external_id: str, content: str) -> None:
        body = {"input": {"itemtype": "Ticket", "items_id": int(external_id), "content": content}}
        with self._lock, self._session() as token:
            self._call("POST", f"Ticket/{int(external_id)}/ITILFollowup", token, body)

    def status(self, external_id: str) -> str | None:
        with self._lock, self._session() as token:
            data = self._call("GET", f"Ticket/{int(external_id)}", token)
        code = (data or {}).get("status") if isinstance(data, dict) else None
        try:
            return GLPI_STATUS.get(int(code))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None

    def ping(self) -> dict[str, Any]:
        with self._lock, self._session() as token:
            me = self._call("GET", "getFullSession", token) or {}
        sess = me.get("session") or {}
        return {"provider": "glpi", "url": self.base, "user": sess.get("glpiname"),
                "entity": sess.get("glpiactive_entity_name")}


def build_provider(settings: Any) -> InternalProvider | GLPIProvider:
    if settings.ticketing == "glpi":
        return GLPIProvider(settings.glpi_url, settings.glpi_app_token, settings.glpi_user_token,
                            verify_tls=settings.glpi_verify_tls, entity_id=settings.glpi_entity_id,
                            category_id=settings.glpi_category_id, group_id=settings.glpi_requester_group_id)
    if settings.ticketing not in {"internal", ""}:
        raise TicketingError(f"TICKETING inconnu : {settings.ticketing} (internal | glpi)")
    return InternalProvider()


# --------------------------------------------------------------------- service
class TicketService:
    """Copie locale des tickets + synchronisation avec le fournisseur (GLPI)."""

    def __init__(self, db_url: str, provider: Any):
        self.engine = get_engine(db_url)
        self.provider = provider
        self._lock = threading.Lock()

    @property
    def provider_name(self) -> str:
        return self.provider.name

    def _row(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        out = dict(row)
        out["followups"] = json.loads(out.pop("followups_json") or "[]")
        out["status_label"] = STATUS_LABELS.get(out["status"], out["status"])
        return out

    def get(self, ticket_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(tickets_t).where(tickets_t.c.id == ticket_id)).mappings().first()
        return self._row(dict(row) if row else None)

    def for_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(tickets_t).where(tickets_t.c.incident_id == incident_id)).mappings().first()
        return self._row(dict(row) if row else None)

    def list(self, status: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        stmt = select(tickets_t).order_by(tickets_t.c.created_at.desc()).limit(limit)
        if status:
            stmt = stmt.where(tickets_t.c.status == status)
        with self.engine.connect() as conn:
            return [self._row(dict(r)) for r in conn.execute(stmt).mappings().all()]  # type: ignore[misc]

    def _update(self, ticket_id: str, **values: Any) -> None:
        values["updated_at"] = utcnow()
        with self.engine.begin() as conn:
            conn.execute(tickets_t.update().where(tickets_t.c.id == ticket_id).values(**values))

    def open_or_update(self, incident: dict[str, Any], report: dict[str, Any] | None, alerts: list[dict[str, Any]],
                       app_url: str, new_alerts: int = 0) -> dict[str, Any]:
        """Crée le ticket de l'incident, ou ajoute un suivi s'il existe déjà."""
        draft = build_ticket(incident, report, alerts, app_url)
        with self._lock:
            existing = self.for_incident(incident["id"])
            if existing is None:
                ticket_id = f"TCK-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3).upper()}"
                now = utcnow()
                with self.engine.begin() as conn:
                    conn.execute(tickets_t.insert().values(
                        id=ticket_id, incident_id=incident["id"], provider=self.provider.name, external_id=None,
                        url=None, title=draft["title"], priority=draft["priority"], status="new",
                        sync_state="local" if self.provider.name == "internal" else "pending", sync_error=None,
                        content=draft["content"], followups_json="[]", created_at=now, updated_at=now))
                self._push_create(ticket_id)
                return self.get(ticket_id)  # type: ignore[return-value]
        followup = {"at": utcnow(), "author": "agent", "content": build_followup(incident, report, new_alerts),
                    "synced": self.provider.name == "internal"}
        follows = existing["followups"] + [followup]
        self._update(existing["id"], title=draft["title"], priority=draft["priority"], content=draft["content"],
                     followups_json=json.dumps(follows, ensure_ascii=False))
        if existing.get("external_id"):
            self._push_followups(existing["id"])
        elif existing["sync_state"] in {"pending", "error"}:
            self._push_create(existing["id"])
        return self.get(existing["id"])  # type: ignore[return-value]

    def add_note(self, ticket_id: str, author: str, content: str) -> dict[str, Any] | None:
        t = self.get(ticket_id)
        if t is None:
            return None
        note = {"at": utcnow(), "author": author, "content": f"<p>{_e(content)}</p>",
                "synced": self.provider.name == "internal"}
        self._update(ticket_id, followups_json=json.dumps(t["followups"] + [note], ensure_ascii=False))
        if t.get("external_id"):
            self._push_followups(ticket_id)
        return self.get(ticket_id)

    def set_status(self, ticket_id: str, status: str) -> dict[str, Any] | None:
        if status not in STATUS_LABELS:
            raise ValueError(f"statut inconnu : {status}")
        if self.get(ticket_id) is None:
            return None
        self._update(ticket_id, status=status)
        return self.get(ticket_id)

    # -------------------------------------------------------------- synchronisation
    def _push_create(self, ticket_id: str) -> None:
        t = self.get(ticket_id)
        if t is None or self.provider.name == "internal" or t.get("external_id"):
            return
        try:
            ref = self.provider.create(t["title"], t["content"], int(t["priority"]))
        except Exception as exc:  # GLPI injoignable : nouvelle tentative plus tard
            self._update(ticket_id, sync_state="error", sync_error=str(exc)[:500])
            return
        self._update(ticket_id, external_id=ref["external_id"], url=ref["url"], sync_state="synced", sync_error=None)
        if t["followups"]:
            self._push_followups(ticket_id)

    def _push_followups(self, ticket_id: str) -> None:
        t = self.get(ticket_id)
        if t is None or not t.get("external_id"):
            return
        follows = t["followups"]
        changed, error = False, None
        for f in follows:
            if f.get("synced"):
                continue
            try:
                self.provider.add_followup(t["external_id"], f["content"])
            except Exception as exc:
                error = str(exc)[:500]
                break
            f["synced"] = True
            changed = True
        values: dict[str, Any] = {"sync_state": "error" if error else "synced", "sync_error": error}
        if changed:
            values["followups_json"] = json.dumps(follows, ensure_ascii=False)
        self._update(ticket_id, **values)

    def sync_pending(self) -> int:
        """Retente les créations et suivis en échec ; met à jour le statut depuis GLPI."""
        if self.provider.name == "internal":
            return 0
        done = 0
        for t in self.list(limit=200):
            if not t.get("external_id"):
                self._push_create(t["id"])
                done += 1
                continue
            if any(not f.get("synced") for f in t["followups"]):
                self._push_followups(t["id"])
            if t["status"] != "closed":
                try:
                    st = self.provider.status(t["external_id"])
                except Exception as exc:
                    self._update(t["id"], sync_state="error", sync_error=str(exc)[:500])
                    continue
                if st and st != t["status"]:
                    self._update(t["id"], status=st)
                    done += 1
        return done
