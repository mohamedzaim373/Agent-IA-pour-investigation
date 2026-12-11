"""Application unifiée : API FastAPI (sous /api) et interface de l'analyste (à la racine).

    uvicorn app.api:app --host 0.0.0.0 --port 8000      →  http://localhost:8000

Authentification : en-tête `Authorization: Bearer <jeton>` (python -m scripts.create_token <analyste>).
L'intégration Wazuh appelle POST /api/alerts/wazuh avec l'en-tête `X-Webhook-Token`.
L'interface (frontend/, construite dans app/static/) est servie par le même processus :
même origine, aucune configuration CORS nécessaire.
"""

from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from agent.entities import AlertFormatError
from agent.runner import Investigator
from app.alerts import AlertQueue
from app.auth import TokenStore
from app.oidc import AuthError, JwksCache, KeycloakPasswordGrant, build_authenticator
from app.evaluation_service import EvaluationService
from app.health import HealthChecker
from app.kb_api import register_kb_routes
from app.live import EventBus, audit_listener, sse_stream
from app.pipeline import IncidentEngine
from app.soc_api import register_soc_routes
from app.ticketing import InternalProvider, TicketingError, TicketService, build_provider
from app.run_manager import RunManager
from app.views import Views, approval_view, raw_chain
from config.settings import Settings, load_settings
from gateway.audit import set_listener as set_audit_listener
from evidence.db import approvals as approvals_t
from evidence.db import audit_log
from gateway.audit import AuditEntry
from gateway.policy import LEVELS, AnalystIdentity

STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_AT, COOKIE_RT = "soc_at", "soc_rt"   # jetons Keycloak en cookies HttpOnly (jamais lisibles par le JavaScript)
CSRF_HEADER = "x-soc-client"                 # exigé sur les requêtes modifiantes authentifiées par cookie
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class LoginBody(BaseModel):
    email: str = Field(min_length=1, max_length=254, description="Adresse e-mail (ou identifiant) Keycloak")
    password: str = Field(min_length=1, max_length=512)


class StartRequest(BaseModel):
    alert_id: str | None = Field(default=None, description="Alerte de la file (GET /api/alerts)")
    scenario_id: str | None = Field(default=None, description="Scénario simulé (backend simulation)")
    alert: dict[str, Any] | None = Field(default=None, description="Alerte Wazuh (JSON) ou saisie manuelle")
    autonomy_level: Literal["N0", "N1", "N2", "N3"] | None = None


class AlertBody(BaseModel):
    alert: dict[str, Any]


class SyncBody(BaseModel):
    level_min: int = Field(default=0, ge=0, le=15)
    hours: int = Field(default=24, ge=1, le=720)
    limit: int = Field(default=200, ge=1, le=1000)


class ApprovalRequestBody(BaseModel):
    approve: bool
    reason: str = Field(default="", max_length=500)


class DirectiveBody(BaseModel):
    type: Literal["invalidate_hypothesis", "impose_lead", "note"]
    text: str = Field(min_length=1, max_length=500)
    hypothesis_id: str | None = None
    tool: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)


class StopBody(BaseModel):
    reason: str = Field(default="", max_length=500)


class EvaluationBody(BaseModel):
    autonomy_level: Literal["N0", "N1", "N2"] = "N2"
    scenarios: list[str] | None = None


def policy_view(policy: Any, analyst: AnalystIdentity) -> dict[str, Any]:
    """Politique en vigueur (config/policy.yaml), telle qu'appliquée par la passerelle."""
    levels = []
    for lvl in LEVELS:
        info = policy.levels.get(lvl, {})
        implemented = policy.level_implemented(lvl)
        auto = sorted(policy.auto_execute(lvl))
        decisions = {}
        for risk in ("read_internal", "read_external", "action"):
            if risk == "action":
                decisions[risk] = "deny"
            elif not implemented:
                decisions[risk] = "not_implemented"
            else:
                decisions[risk] = "allow" if risk in auto else "needs_approval"
        levels.append({"level": lvl, "name": info.get("name", lvl), "description": info.get("description", ""),
                       "implemented": implemented, "auto_execute": auto, "decisions": decisions})
    tools = []
    for name, cfg in policy.tools.items():
        tools.append({
            "name": name, "description": cfg.get("description", ""), "risk": cfg.get("risk", "action"),
            "enabled": bool(cfg.get("enabled", False)), "reversible": cfg.get("reversible"),
            "max_calls": cfg.get("max_calls"), "timeout_s": cfg.get("timeout_s"),
            "max_window_minutes": cfg.get("max_window_minutes"), "max_results": cfg.get("max_results"),
            "max_k": cfg.get("max_k"), "allowed_indices": cfg.get("allowed_indices"),
            "allowed_providers": cfg.get("allowed_providers"),
            "forbid_internal_observables": cfg.get("forbid_internal_observables"),
            "granted_to_me": name in analyst.tools,
        })
    return {
        "version": policy.version, "sha256": policy.sha256, "source": Path(policy.source).name,
        "max_level": policy.max_level, "default_level": policy.default_level, "levels": levels,
        "risk_classes": policy.data.get("risk_classes", {}), "budgets": policy.budgets, "approval": policy.approval,
        "privacy": policy.privacy, "tools": tools,
        "external_whitelist": policy.tools.get("ti_lookup", {}).get("allowed_providers", []),
        "my_role": {"role": analyst.role, "max_autonomy": analyst.max_autonomy, "tools": sorted(analyst.tools),
                    "can_approve": analyst.can_approve, "can_read_audit": analyst.can_read_audit},
    }


def create_app(settings: Settings | None = None, investigator: Investigator | None = None,
               jwks: JwksCache | None = None, kc_post: Any = None) -> FastAPI:
    settings = settings or load_settings()
    investigator = investigator or Investigator(settings)
    tokens = TokenStore(settings.data_dir / "tokens.json")

    def session_opened(identity: AnalystIdentity, claims: dict[str, Any]) -> None:
        investigator.audit.append(
            investigation_id=None, actor=identity.actor, event_type="session_start", decision="keycloak",
            reason=f"connexion de {identity.name} ({identity.role})",
            details={"provider": "keycloak", "sid": claims.get("sid"), "roles": identity.role.split("+"),
                     "auth_time": claims.get("auth_time"), "acr": claims.get("acr")},
        )

    auth = build_authenticator(settings, investigator.identities, tokens, on_new_session=session_opened, jwks=jwks)
    password_grant = None
    if settings.auth_mode in {"keycloak", "mixed"} and settings.keycloak_url:
        password_grant = KeycloakPasswordGrant(settings.keycloak_token_url, settings.keycloak_logout_url,
                                               settings.keycloak_client_id, settings.keycloak_verify_tls, post=kc_post)
    queue = AlertQueue(settings.database_url)
    manager = RunManager(investigator, max_workers=max(2, settings.pipeline_max_parallel))
    try:
        provider = build_provider(settings)
        ticketing_error = None
    except TicketingError as exc:  # GLPI mal configuré : tickets conservés localement, erreur visible
        provider, ticketing_error = InternalProvider(), str(exc)
    tickets = TicketService(settings.database_url, provider)
    health = HealthChecker(investigator, tickets=tickets, ticketing_error=ticketing_error)
    pipeline = IncidentEngine(settings=settings, investigator=investigator, queue=queue, manager=manager, tickets=tickets)
    manager.on_finish = pipeline.on_run_finished
    views = Views(investigator, manager, queue)
    evals = EvaluationService(investigator)
    evals.recover()
    # Temps réel : audit, chaîne automatique, investigations, évaluations et index poussés sur un seul bus.
    bus = EventBus()
    set_audit_listener(investigator.audit.db_url, audit_listener(bus))
    pipeline.bus = bus
    evals.bus = bus
    manager.listener = lambda inv_id, ev: bus.publish(
        ["investigation"] + (["approvals"] if ev.get("type") == "approval_pending" else []),
        source="run", type=ev.get("type"), investigation_id=inv_id, run_seq=ev.get("seq"))
    if settings.backend == "simulation" and settings.simulation_seed_queue and not queue.list(limit=1):
        queue.sync(investigator.siem(), analyst_id="system")  # file pré-remplie (tests, démonstration manuelle)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if settings.kb_enabled and investigator.kb is not None:
            investigator.kb.on_change = lambda: bus.publish(["kb"], source="kb", type="kb_state",
                                                            status=investigator.kb.state.get("status"))
            if settings.kb_auto_index:
                investigator.kb.ensure_index(background=True)  # index Qdrant construit en tâche de fond s'il manque
        pipeline.start()  # chaîne automatique : regroupement, investigation, ticket (et lecture de Wazuh en live)
        yield
        pipeline.stop()
        manager.shutdown()
        set_audit_listener(investigator.audit.db_url, None)

    app = FastAPI(title="SOC Investigator — agent IA d'investigation d'incidents", version="2.0",
                  docs_url="/api/docs", openapi_url="/api/openapi.json", lifespan=lifespan,
                  description="Planification, interrogation multi-sources et chronologie argumentée sous contrôle.")
    origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
    if origins:
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                           allow_headers=["Authorization", "Content-Type", CSRF_HEADER], allow_credentials=True)
    app.state.manager, app.state.investigator, app.state.alerts, app.state.evaluations = manager, investigator, queue, evals
    app.state.pipeline, app.state.tickets, app.state.ticketing_error = pipeline, tickets, ticketing_error
    app.state.bus = bus
    api = APIRouter(prefix="/api")

    # ------------------------------------------------------------ sécurité
    def set_session(response: Response, tok: dict[str, Any]) -> None:
        common = {"httponly": True, "samesite": "strict", "secure": settings.cookie_secure, "path": "/api"}
        response.set_cookie(COOKIE_AT, tok["access_token"], max_age=max(30, int(tok.get("expires_in") or 300)), **common)
        if tok.get("refresh_token"):
            rt_age = int(tok.get("refresh_expires_in") or 0) or 36000
            response.set_cookie(COOKIE_RT, tok["refresh_token"], max_age=rt_age, **common)

    def clear_session(response: Response) -> None:
        for name in (COOKIE_AT, COOKIE_RT):
            response.delete_cookie(name, path="/api", httponly=True, samesite="strict", secure=settings.cookie_secure)

    def current_analyst(request: Request, response: Response,
                        authorization: str | None = Header(default=None)) -> AnalystIdentity:
        token = authorization.split(" ", 1)[1].strip() if authorization and authorization.lower().startswith("bearer ") else None
        via_cookie = token is None and (COOKIE_AT in request.cookies or COOKIE_RT in request.cookies)
        try:
            if via_cookie:
                if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
                    raise AuthError(403, "requête refusée : en-tête X-SOC-Client manquant (protection CSRF)")
                token = request.cookies.get(COOKIE_AT)
                identity = None
                if token:
                    try:
                        identity = auth.authenticate(token)
                    except AuthError as exc:
                        if exc.status != 401 or not request.cookies.get(COOKIE_RT):
                            raise
                if identity is None:  # jeton d'accès expiré : rafraîchissement transparent
                    if password_grant is None or not request.cookies.get(COOKIE_RT):
                        raise AuthError(401, "session expirée : reconnectez-vous")
                    tok = password_grant.refresh(request.cookies[COOKIE_RT])
                    identity = auth.authenticate(tok["access_token"])
                    set_session(response, tok)
                return identity
            return auth.authenticate(token)
        except AuthError as exc:
            headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
            raise HTTPException(exc.status, str(exc), headers=headers) from exc

    def require_actor(analyst: AnalystIdentity) -> None:
        if not analyst.tools:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"le rôle {analyst.role} est en lecture seule")

    def require_investigation(investigation_id: str) -> dict[str, Any]:
        inv = investigator.store.get_investigation(investigation_id)
        if inv is None:
            if manager.get(investigation_id) is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "investigation inconnue")
            return {"id": investigation_id, "status": "queued", "analyst_id": manager.get(investigation_id).analyst_id,
                    "alert": {}, "metadata": {}, "autonomy_level": None, "created_at": None}
        return inv

    def visible_investigations(analyst: AnalystIdentity) -> set[str] | None:
        """None : tout le journal ; sinon les investigations lancées par l'analyste et celles de la chaîne
        automatique (identité de permanence du SOC), qui sont le travail commun de l'équipe."""
        if analyst.can_read_audit:
            return None
        shared = {analyst.analyst_id, settings.webhook_analyst}
        return {r["id"] for r in investigator.store.list_investigations(100_000) if r["analyst_id"] in shared}

    # ------------------------------------------------------------- lancement
    def launch(analyst: AnalystIdentity, body: StartRequest, source: str = "direct") -> dict[str, Any]:
        require_actor(analyst)
        scenario = None
        if body.alert_id:
            alert_row = queue.get(body.alert_id)
            if alert_row is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"alerte inconnue : {body.alert_id}")
            if alert_row["status"] == "dismissed":
                raise HTTPException(status.HTTP_409_CONFLICT, "alerte classée sans suite")
            raw = alert_row["raw"]
            if alert_row.get("scenario_id") and settings.backend == "simulation":
                from connectors.simulation import load_scenario

                scenario = load_scenario(alert_row["scenario_id"])
        elif body.scenario_id:
            if settings.backend != "simulation":
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "scénarios disponibles avec BACKEND=simulation")
            from connectors.simulation import load_scenario

            try:
                scenario = load_scenario(body.scenario_id)
            except FileNotFoundError as exc:
                raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
            raw = body.alert or scenario["alert"]
            try:
                alert_row, _ = queue.add(raw, source="scenario", created_by=analyst.analyst_id,
                                         scenario_id=scenario["id"])
            except AlertFormatError as exc:
                raise HTTPException(422, str(exc)) from exc
        elif body.alert:
            raw = body.alert
            try:
                alert_row, _ = queue.add(raw, source="manual" if raw.get("manual") else source,
                                         created_by=analyst.analyst_id)
            except AlertFormatError as exc:
                raise HTTPException(422, str(exc)) from exc
        else:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "préciser alert_id, scenario_id ou alert")
        effective, notes = investigator.policy.effective_level(body.autonomy_level, analyst)
        run = manager.start(raw, analyst_id=analyst.analyst_id, autonomy_level=body.autonomy_level, scenario=scenario,
                            metadata_extra={"alert_id": alert_row["id"]})
        queue.link(alert_row["id"], run.investigation_id)
        return {"investigation_id": run.investigation_id, "alert_id": alert_row["id"], "autonomy_level": effective,
                "notes": notes}

    # ----------------------------------------------------------- général
    @api.get("/stream")
    def stream(request: Request, response: Response, after: int = Query(0, ge=0),
               _: AnalystIdentity = Depends(current_analyst)) -> StreamingResponse:
        """Flux temps réel (Server-Sent Events) : identifiants des objets modifiés, relus par l'interface."""
        out = StreamingResponse(
            sse_stream(bus, after, is_disconnected=request.is_disconnected), media_type="text/event-stream",
            headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"})
        for key, value in response.raw_headers:  # cookies renouvelés par le rafraîchissement de session
            if key.lower() == b"set-cookie":
                out.raw_headers.append((key, value))
        return out

    @api.get("/health")
    def get_health() -> dict[str, Any]:
        return {"status": "ok", "backend": settings.backend, "llm": settings.effective_llm, "llm_configured": settings.llm_provider,
                "auth": settings.auth_mode,
                "llm_model": {"groq": settings.groq_model, "ollama": settings.ollama_model}.get(settings.effective_llm,
                                                                                               "rules-baseline"),
                "policy_version": investigator.policy.version, "attack_kb": investigator.rag.kb_version,
                "knowledge_base": (investigator.kb.state.get("status") if investigator.kb is not None
                                   else ("unavailable" if getattr(investigator, "kb_error", None) else "disabled")),
                "database": investigator.store.engine.dialect.name, "frontend": (STATIC_DIR / "index.html").exists(),
                "ticketing": tickets.provider_name, "llm_label": llm_label(),
                "pipeline": {"enabled": settings.pipeline_enabled, "window_min": settings.pipeline_window_min,
                             "min_level": settings.pipeline_min_level, "autonomy": settings.pipeline_autonomy,
                             "sources": ["webhook"] + (["indexeur"] if settings.backend == "live" and settings.pipeline_poll_s > 0 else [])},
                "knowledge_sources": kb_source_labels()}

    def llm_label() -> str:
        if settings.effective_llm == "offline":
            return "règles (clé Groq absente)" if settings.llm_provider == "groq" else "modèle à règles"
        return {"groq": f"Groq · {settings.groq_model}", "ollama": f"Ollama · {settings.ollama_model}"}.get(
            settings.effective_llm, settings.effective_llm)

    def kb_source_labels() -> list[str]:
        """Collections réellement indexées (métadonnées de l'index Qdrant)."""
        from rag.kb.schema import COLLECTION_LABELS
        kb = investigator.kb if settings.kb_enabled else None
        meta = (kb.state.get("index") or {}) if kb is not None else {}
        indexed = [c for c, info in (meta.get("collections") or {}).items() if (info or {}).get("documents")]
        return [COLLECTION_LABELS.get(c, c) for c in indexed] or ["MITRE ATT&CK"]

    @api.get("/reference")
    def reference(_: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        """Données de référence de l'interface, toutes lues dans le service (rien n'est figé côté navigateur)."""
        from app.ticketing import STATUS_LABELS
        from rag.kb.schema import COLLECTION_LABELS, COLLECTIONS

        rag = investigator.rag
        pol = investigator.policy
        return {
            "attack": {"version": rag.kb_version,
                       "tactics": [{"id": t, "name": rag.tactic_names.get(t, t)} for t in rag.tactic_order]},
            "autonomy_levels": [{"level": lvl, "name": pol.levels.get(lvl, {}).get("name", lvl),
                                 "implemented": pol.level_implemented(lvl)} for lvl in LEVELS if lvl in pol.levels],
            "ticket_statuses": [{"id": k, "label": v} for k, v in STATUS_LABELS.items()],
            "kb_collections": [{"id": k, "label": COLLECTION_LABELS.get(k, k), "description": v} for k, v in COLLECTIONS.items()],
            "objectives": {"max_duration_s": settings.objective_duration_s},
            "ticketing": tickets.provider_name,
        }

    @api.get("/auth/config")
    def auth_config() -> dict[str, Any]:
        """Mode de connexion de l'interface (public : aucun secret, client Keycloak public + PKCE)."""
        return auth.public_config(settings)

    @api.post("/auth/login")
    def login(body: LoginBody, response: Response) -> dict[str, Any]:
        """Connexion par e-mail et mot de passe, vérifiés par Keycloak ; la session est portée par des cookies HttpOnly."""
        if password_grant is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "connexion Keycloak non configurée (AUTH_MODE, KEYCLOAK_URL)")
        email = body.email.strip()
        try:
            tok = password_grant.login(email, body.password)
            identity = auth.authenticate(tok["access_token"])
        except AuthError as exc:
            investigator.audit.append(investigation_id=None, actor="anonymous", event_type="login_failed",
                                      decision="refused", reason=str(exc)[:300], details={"login": email[:254]})
            raise HTTPException(exc.status, str(exc)) from exc
        set_session(response, tok)
        return me(identity)

    @api.post("/auth/logout")
    def logout(request: Request, response: Response) -> dict[str, Any]:
        rt = request.cookies.get(COOKIE_RT)
        if rt and password_grant is not None:
            password_grant.logout(rt)  # fin de la session Keycloak (SSO)
        if COOKIE_AT in request.cookies or rt:
            actor = "system"
            try:
                actor = auth.authenticate(request.cookies.get(COOKIE_AT)).actor
            except AuthError:
                pass
            investigator.audit.append(investigation_id=None, actor=actor, event_type="session_end",
                                      decision="logout", reason="déconnexion depuis l'interface")
        clear_session(response)
        return {"ok": True}

    @api.get("/health/connectors")
    def connectors(force: bool = False, _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        return health.check(force=force)

    @api.get("/me")
    def me(analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        return {"analyst_id": analyst.analyst_id, "name": analyst.name, "role": analyst.role,
                "max_autonomy": analyst.max_autonomy, "tools": sorted(analyst.tools),
                "can_approve": analyst.can_approve, "can_read_audit": analyst.can_read_audit,
                "policy_max_level": investigator.policy.max_level, "default_level": investigator.policy.default_level}

    @api.get("/policy")
    def get_policy(analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        return policy_view(investigator.policy, analyst)

    @api.get("/stats")
    def stats(_: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        return views.stats()

    @api.get("/scenarios")
    def scenarios(_: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        from app.evaluation_service import scenario_kind
        from connectors.simulation import list_scenarios, load_scenario

        out = []
        for sid in list_scenarios():
            s = load_scenario(sid)
            truth = s.get("ground_truth", {})
            out.append({"id": sid, "name": s.get("name"), "description": s.get("description"),
                        "kind": scenario_kind(s), "expected_verdict": truth.get("verdict"),
                        "techniques": truth.get("techniques", []), "atomic_tests": s.get("atomic_tests", []),
                        # alertes rejouables dans la chaîne automatique (événements portant une règle Wazuh)
                        "replay_alerts": sum(1 for d in s.get("logs", []) if (d.get("_source", d)).get("rule"))})
        return out

    # ------------------------------------------------------------ alertes
    @api.get("/alerts")
    def list_alerts(level_min: int = Query(0, ge=0, le=15), host: str | None = None, q: str | None = None,
                    status_: str | None = Query(None, alias="status"),
                    _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        return queue.list(level_min=level_min, host=host, q=q, status=status_)

    @api.get("/alerts/{alert_id}")
    def get_alert(alert_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        row = queue.get(alert_id)
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "alerte inconnue")
        return row

    @api.post("/alerts", status_code=status.HTTP_201_CREATED)
    def create_alert(body: AlertBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        try:
            if body.alert.get("manual"):
                row, created = queue.add(body.alert, source="manual", created_by=analyst.analyst_id)
            else:  # alerte Wazuh collée : même chaîne automatique que le webhook
                res = pipeline.ingest(body.alert, source="json", created_by=analyst.analyst_id)
                row, created = queue.get(res["alert_id"]), res["created"]
        except AlertFormatError as exc:
            raise HTTPException(422, str(exc)) from exc
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="alert_received",
                                  decision="created" if created else "duplicate", reason=row["description"][:300],
                                  details={"alert_id": row["id"], "source": row["source"]})
        return {**row, "created": created}

    @api.post("/alerts/sync")
    def sync_alerts(body: SyncBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        try:
            res = queue.sync(investigator.siem(), level_min=body.level_min, hours=body.hours, limit=body.limit,
                             analyst_id=analyst.analyst_id,
                             ingest=pipeline.ingest if settings.pipeline_enabled else None)
        except Exception as exc:  # SIEM injoignable : erreur explicite
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"SIEM injoignable : {exc}") from exc
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="alerts_sync",
                                  decision="ok", reason=f"{res['added']} nouvelle(s) alerte(s)", details=res)
        return res

    @api.post("/alerts/{alert_id}/dismiss")
    def dismiss_alert(alert_id: str, body: StopBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        if not body.reason.strip():
            raise HTTPException(422, "motif obligatoire pour classer une alerte sans suite")
        if not queue.dismiss(alert_id, analyst.analyst_id):
            raise HTTPException(status.HTTP_409_CONFLICT, "alerte déjà traitée ou inconnue")
        investigator.audit.append(investigation_id=None, actor=analyst.actor, event_type="alert_dismissed",
                                  decision="dismissed", reason=body.reason[:500], details={"alert_id": alert_id})
        return {"alert_id": alert_id, "status": "dismissed"}

    @api.post("/alerts/wazuh", status_code=status.HTTP_202_ACCEPTED)
    def wazuh_webhook(alert: dict[str, Any], x_webhook_token: str | None = Header(default=None)) -> dict[str, Any]:
        if not settings.webhook_token or not x_webhook_token or not hmac.compare_digest(
                settings.webhook_token, x_webhook_token):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "jeton d'intégration invalide")
        try:
            res = pipeline.ingest(alert, source="wazuh_webhook", created_by="wazuh")
        except AlertFormatError as exc:
            raise HTTPException(422, str(exc)) from exc
        # L'alerte est rattachée à un incident ; l'investigation est lancée automatiquement à la fin de la
        # période de regroupement (PIPELINE_QUIET_S), puis le ticket est ouvert.
        return {"alert_id": res["alert_id"], "incident_id": res["incident_id"], "created": res["created"]}

    # ------------------------------------------------------- investigations
    @api.post("/investigations", status_code=status.HTTP_202_ACCEPTED)
    def create_investigation(body: StartRequest, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        return launch(analyst, body, source="json")

    @api.get("/investigations")
    def list_investigations(_: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        return views.list()

    @api.get("/investigations/{investigation_id}")
    def get_investigation(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        row = require_investigation(investigation_id)
        out = views.summary(row)
        out["pending_approval_list"] = [approval_view(a, investigator.policy)
                                        for a in manager.approver.pending(investigation_id)]
        return out

    @api.get("/investigations/{investigation_id}/events")
    def get_events(investigation_id: str, after: int = Query(0, ge=0),
                   _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        require_investigation(investigation_id)
        return manager.events(investigation_id, after)

    @api.get("/investigations/{investigation_id}/plan")
    def get_plan(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_investigation(investigation_id)
        return views.plan(investigation_id)

    @api.get("/investigations/{investigation_id}/hypotheses")
    def get_hypotheses(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        require_investigation(investigation_id)
        return views.hypotheses(investigation_id)

    @api.get("/investigations/{investigation_id}/observables")
    def get_observables(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        require_investigation(investigation_id)
        return views.observables(investigation_id)

    @api.get("/investigations/{investigation_id}/tool-calls")
    def get_tool_calls(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        require_investigation(investigation_id)
        return views.tool_calls(investigation_id)

    @api.get("/investigations/{investigation_id}/timeline")
    def get_timeline(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_investigation(investigation_id)
        return views.timeline(investigation_id)

    @api.get("/investigations/{investigation_id}/attack")
    def get_attack(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_investigation(investigation_id)
        return views.attack(investigation_id)

    @api.get("/investigations/{investigation_id}/evidence")
    def get_evidence(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        require_investigation(investigation_id)
        return [e.to_dict() for e in investigator.store.list(investigation_id)]

    @api.get("/investigations/{investigation_id}/evidence/{evidence_id}")
    def get_one_evidence(investigation_id: str, evidence_id: str,
                         _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_investigation(investigation_id)
        ev = investigator.store.get(investigation_id, evidence_id)
        if ev is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"preuve {evidence_id} introuvable")
        return ev.to_dict()

    @api.get("/investigations/{investigation_id}/report")
    def get_report(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        report = investigator.store.get_report(investigation_id)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "rapport disponible à la fin de l'investigation")
        return report

    @api.get("/investigations/{investigation_id}/report.md", response_class=PlainTextResponse)
    def get_report_md(investigation_id: str, _: AnalystIdentity = Depends(current_analyst)) -> str:
        report = investigator.store.get_report(investigation_id)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "rapport disponible à la fin de l'investigation")
        return report["markdown"]

    @api.post("/investigations/{investigation_id}/directives")
    def add_directive(investigation_id: str, body: DirectiveBody,
                      analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_investigation(investigation_id)
        if not analyst.can_approve:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "rôle non habilité à orienter l'agent")
        directive = dict(body.model_dump(), analyst_id=analyst.analyst_id)
        if not manager.add_directive(investigation_id, directive):
            raise HTTPException(status.HTTP_409_CONFLICT, "investigation terminée ou inconnue")
        return {"accepted": True, "note": "prise en compte à la prochaine révision du plan"}

    @api.post("/investigations/{investigation_id}/stop")
    def stop_investigation(investigation_id: str, body: StopBody,
                           analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_investigation(investigation_id)
        if not (analyst.can_approve and analyst.tools):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "rôle non habilité à arrêter une investigation")
        if not manager.stop(investigation_id, analyst_id=analyst.analyst_id, reason=body.reason.strip()):
            raise HTTPException(status.HTTP_409_CONFLICT, "investigation déjà terminée")
        return {"investigation_id": investigation_id, "stopping": True}

    # ---------------------------------------------------------- approbations
    @api.get("/approvals")
    def list_approvals(status_: str = Query("pending", alias="status"), investigation_id: str | None = None,
                       limit: int = Query(500, ge=1, le=5000),
                       _: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        stmt = select(approvals_t).order_by(approvals_t.c.id.desc()).limit(limit)
        if status_ != "all":
            stmt = stmt.where(approvals_t.c.status == status_)
        if investigation_id:
            stmt = stmt.where(approvals_t.c.investigation_id == investigation_id)
        import json as _json

        with investigator.store.engine.connect() as conn:
            rows = [dict(r) for r in conn.execute(stmt).mappings().all()]
        out = []
        for r in rows:
            r["args"] = _json.loads(r.pop("args_json"))
            out.append(approval_view(r, investigator.policy))
        return out

    @api.post("/approvals/{approval_id}")
    def decide(approval_id: int, body: ApprovalRequestBody,
               analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        if not analyst.can_approve:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "rôle non habilité à valider")
        if not body.approve and investigator.policy.approval.get("require_reason_on_reject", True) and not body.reason:
            raise HTTPException(422, "motif obligatoire pour un refus")
        ok = manager.approver.decide(approval_id, approved=body.approve, analyst_id=analyst.analyst_id,
                                     reason=body.reason or ("approuvé" if body.approve else "refusé"))
        if not ok:
            raise HTTPException(status.HTTP_409_CONFLICT, "demande déjà traitée ou inconnue")
        row = manager.approver.get(approval_id)
        return approval_view(row, investigator.policy) if row else {"id": approval_id}

    # ------------------------------------------------------------------ audit
    @api.get("/audit")
    def audit_list(investigation_id: str | None = None, event_type: str | None = None,
                   limit: int = Query(2000, ge=1, le=20000),
                   analyst: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        allowed = visible_investigations(analyst)
        if investigation_id and allowed is not None and investigation_id not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "lecture de l'audit réservée")
        stmt = select(audit_log).order_by(audit_log.c.seq.desc()).limit(limit)
        if investigation_id:
            stmt = stmt.where(audit_log.c.investigation_id == investigation_id)
        elif allowed is not None:
            stmt = stmt.where(audit_log.c.investigation_id.in_(allowed or {"-"}))
        if event_type:
            stmt = stmt.where(audit_log.c.event_type == event_type)
        with investigator.store.engine.connect() as conn:
            rows = conn.execute(stmt).mappings().all()
        return [AuditEntry.from_row(dict(r)).to_dict() for r in reversed(rows)]

    @api.get("/audit/verify")
    def audit_verify(analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        if not analyst.can_read_audit:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "lecture de l'audit réservée")
        res = investigator.audit.verify()
        return {"ok": res.ok, "checked": res.checked, "head_hash": res.head_hash, "errors": res.errors}

    @api.get("/audit/chain")
    def audit_chain(analyst: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        """Lignes brutes du journal, pour recalculer la chaîne dans le navigateur."""
        if not analyst.can_read_audit:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "lecture de l'audit réservée")
        return raw_chain(investigator.audit.engine)

    @api.get("/audit/{investigation_id}")
    def audit_entries(investigation_id: str, analyst: AnalystIdentity = Depends(current_analyst)) -> list[dict[str, Any]]:
        inv = require_investigation(investigation_id)
        if not (analyst.can_read_audit or inv.get("analyst_id") == analyst.analyst_id):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "lecture de l'audit réservée")
        return [e.to_dict() for e in investigator.audit.entries(investigation_id)]

    # ------------------------------------------------------------- évaluation
    @api.get("/evaluations")
    def list_evaluations(_: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        return {"running": evals.running, "runs": evals.list()}

    @api.post("/evaluations", status_code=status.HTTP_202_ACCEPTED)
    def run_evaluation(body: EvaluationBody, analyst: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        require_actor(analyst)
        try:
            run_id = evals.start(requested_by=analyst.analyst_id, level=body.autonomy_level, scenarios=body.scenarios)
        except RuntimeError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        return {"id": run_id}

    @api.get("/evaluations/{run_id}")
    def get_evaluation(run_id: str, _: AnalystIdentity = Depends(current_analyst)) -> dict[str, Any]:
        run = evals.get(run_id)
        if run is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "campagne inconnue")
        return run

    register_kb_routes(api, investigator=investigator, queue=queue, current_analyst=current_analyst,
                       require_actor=require_actor)
    register_soc_routes(api, settings=settings, investigator=investigator, pipeline=pipeline, tickets=tickets,
                        manager=manager, current_analyst=current_analyst, require_actor=require_actor)
    app.include_router(api)

    # ------------------------------------------------- interface de l'analyste
    @app.get("/{full_path:path}", include_in_schema=False)
    def frontend(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "route d'API inconnue")
        index = STATIC_DIR / "index.html"
        if not index.exists():
            return HTMLResponse(
                "<h1>Interface non construite</h1><p>Exécuter <code>cd frontend && npm install && npm run build</code>"
                " (ou utiliser l'image Docker). L'API est disponible sous <a href='/api/docs'>/api/docs</a>.</p>",
                status_code=503)
        candidate = (STATIC_DIR / full_path).resolve()
        if full_path and candidate.is_file() and STATIC_DIR.resolve() in candidate.parents:
            headers = {"Cache-Control": "public, max-age=31536000, immutable"} if full_path.startswith("assets/") else {}
            return FileResponse(candidate, headers=headers)
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


def __getattr__(name: str):  # pragma: no cover - point d'entrée « uvicorn app.api:app »
    # Construction paresseuse : importer le module (tests) ne démarre pas le service.
    if name == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
