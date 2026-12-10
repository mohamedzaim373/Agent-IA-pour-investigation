"""Schéma de la base de données (SQLAlchemy Core).

SQLite par défaut (prototype), PostgreSQL par simple changement de DB_URL
(par ex. postgresql+psycopg://investigator:***@postgres:5432/investigator).

Tables :
  investigations  cas d'investigation et versions (GT-05)
  audit_log       journal d'audit en ajout seul, chaîné SHA-256 (GT-01, GT-02)
  evidence        mémoire de preuves (observations sourcées)
  reports         rapports produits et résultat de leur validation
  approvals       demandes de validation humaine (EF-19, GT-04)
  alerts          file des alertes reçues du SIEM (EF-01)
  evaluations     campagnes d'évaluation lancées depuis l'interface (chapitre 14)
  ti_cache        cache des enrichissements de Threat Intelligence
  kev_catalog     catalogue CISA KEV (recherches exactes par CVE, pas d'embeddings)
  cve_records     fiches CVE de la NVD (instantané des CVE KEV + cache des requêtes à l'API)
  correlations    corrélations d'alertes calculées (séquences, vérifications, conclusion)
  incidents       incidents ouverts automatiquement (alertes corrélées), suivis jusqu'au ticket
  incident_alerts rattachement des alertes aux incidents
  tickets         tickets SOC (copie locale ; GLPI quand il est configuré)
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Float,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    text,
)
from sqlalchemy.engine import Engine

metadata = MetaData()

investigations = Table(
    "investigations",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("created_at", String(40), nullable=False),
    Column("finished_at", String(40)),
    Column("status", String(32), nullable=False),
    Column("analyst_id", String(64), nullable=False),
    Column("autonomy_level", String(4), nullable=False),
    Column("alert_json", Text, nullable=False),
    Column("metadata_json", Text, nullable=False, default="{}"),
    Column("verdict", String(32)),
    Column("stop_reason", Text),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("seq", Integer, primary_key=True, autoincrement=False),
    Column("ts", String(40), nullable=False),
    Column("investigation_id", String(64)),
    Column("actor", String(96), nullable=False),
    Column("event_type", String(40), nullable=False),
    Column("tool", String(64)),
    Column("params_json", Text),
    Column("result_hash", String(64)),
    Column("decision", String(32)),
    Column("reason", Text),
    Column("duration_ms", Float),
    Column("details_json", Text),
    Column("prev_hash", String(64), nullable=False),
    Column("entry_hash", String(64), nullable=False),
)

evidence = Table(
    "evidence",
    metadata,
    Column("pk", Integer, primary_key=True, autoincrement=True),
    Column("investigation_id", String(64), nullable=False, index=True),
    Column("evidence_id", String(16), nullable=False),
    Column("audit_seq", Integer, nullable=False),
    Column("source", String(64), nullable=False),
    Column("tool", String(64), nullable=False),
    Column("query_json", Text, nullable=False),
    Column("observed_at", String(40)),
    Column("host", String(128)),
    Column("event_type", String(64)),
    Column("summary", Text, nullable=False),
    Column("excerpt_json", Text, nullable=False),
    Column("item_hash", String(64), nullable=False),
    Column("raw_ref", String(128)),
    Column("flags_json", Text, nullable=False, default="[]"),
    Column("created_at", String(40), nullable=False),
    UniqueConstraint("investigation_id", "evidence_id", name="uq_evidence_id"),
)

reports = Table(
    "reports",
    metadata,
    Column("investigation_id", String(64), primary_key=True),
    Column("created_at", String(40), nullable=False),
    Column("report_json", Text, nullable=False),
    Column("markdown", Text, nullable=False),
    Column("validation_json", Text, nullable=False),
)

approvals = Table(
    "approvals",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("investigation_id", String(64), nullable=False, index=True),
    Column("tool", String(64), nullable=False),
    Column("args_json", Text, nullable=False),
    Column("justification", Text),
    Column("risk", String(32)),
    Column("status", String(16), nullable=False),  # pending | approved | rejected | expired
    Column("requested_at", String(40), nullable=False),
    Column("decided_at", String(40)),
    Column("analyst_id", String(64)),
    Column("reason", Text),
)

alerts = Table(
    "alerts",
    metadata,
    Column("id", String(128), primary_key=True),
    Column("received_at", String(40), nullable=False),
    Column("source", String(32), nullable=False),  # wazuh_sync | wazuh_webhook | manual | json | scenario
    Column("timestamp", String(40)),
    Column("rule_id", String(32)),
    Column("level", Integer, nullable=False, default=0),
    Column("description", Text, nullable=False),
    Column("host", String(128)),
    Column("agent_ip", String(64)),
    Column("mitre_json", Text, nullable=False, default="[]"),
    Column("raw_json", Text, nullable=False),
    Column("status", String(16), nullable=False),  # new | investigating | investigated | dismissed
    Column("investigation_id", String(64)),
    Column("scenario_id", String(16)),
    Column("created_by", String(64)),
)

evaluations = Table(
    "evaluations",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("started_at", String(40), nullable=False),
    Column("finished_at", String(40)),
    Column("status", String(16), nullable=False),  # running | completed | error
    Column("requested_by", String(64), nullable=False),
    Column("params_json", Text, nullable=False),
    Column("summary_json", Text),
    Column("rows_json", Text),
    Column("error", Text),
)

ti_cache = Table(
    "ti_cache",
    metadata,
    Column("key", String(256), primary_key=True),
    Column("provider", String(32), nullable=False),
    Column("value", String(512), nullable=False),
    Column("response_json", Text, nullable=False),
    Column("fetched_at", Float, nullable=False),
)


kev_catalog = Table(
    "kev_catalog",
    metadata,
    Column("cve_id", String(32), primary_key=True),
    Column("vendor", String(256)),
    Column("product", String(256)),
    Column("name", Text),
    Column("date_added", String(16)),
    Column("due_date", String(16)),
    Column("ransomware", String(16)),
    Column("required_action", Text),
    Column("description", Text),
    Column("notes", Text),
    Column("cwes_json", Text, nullable=False, default="[]"),
    Column("catalog_version", String(32), nullable=False),
)

cve_records = Table(
    "cve_records",
    metadata,
    Column("cve_id", String(32), primary_key=True),
    Column("published", String(16)),
    Column("last_modified", String(16)),
    Column("status", String(64)),
    Column("cvss_version", String(8)),
    Column("cvss_score", Float),
    Column("cvss_severity", String(16)),
    Column("cvss_vector", String(256)),
    Column("cwe_json", Text, nullable=False, default="[]"),
    Column("description", Text),
    Column("references_json", Text, nullable=False, default="[]"),
    Column("source", String(32), nullable=False),  # nvd-snapshot | nvd-api
    Column("fetched_at", Float, nullable=False),
)


correlations = Table(
    "correlations",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("created_at", String(40), nullable=False),
    Column("analyst_id", String(64), nullable=False),
    Column("alert_id", String(128)),
    Column("pattern", String(64)),
    Column("score", Integer, nullable=False, default=0),
    Column("verified", Integer, nullable=False, default=0),
    Column("alerts", Integer, nullable=False, default=0),
    Column("result_json", Text, nullable=False),
)


incidents = Table(
    "incidents",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("created_at", String(40), nullable=False),
    Column("updated_at", String(40), nullable=False),
    # collecting | investigating | investigated | error | closed
    Column("status", String(16), nullable=False),
    Column("title", Text, nullable=False),
    Column("batch", String(64)),             # rejeu d'un scénario (démo) ; None pour Wazuh
    Column("max_level", Integer, nullable=False, default=0),
    Column("alert_count", Integer, nullable=False, default=0),
    Column("first_seen", String(40)),
    Column("last_seen", String(40)),
    Column("entities_json", Text, nullable=False, default="{}"),   # hosts, ips, users
    Column("rules_json", Text, nullable=False, default="[]"),
    Column("mitre_json", Text, nullable=False, default="[]"),
    Column("investigation_id", String(64)),
    Column("history_json", Text, nullable=False, default="[]"),    # investigations successives
    Column("verdict", String(32)),
    Column("severity", String(16)),
    Column("confidence", Float),
    Column("risk_score", Integer),
    Column("summary", Text),
    Column("pattern", String(64)),
    Column("pending_update", Integer, nullable=False, default=0),  # nouvelles alertes après investigation
    Column("closed_by", String(64)),
)

incident_alerts = Table(
    "incident_alerts",
    metadata,
    Column("incident_id", String(32), nullable=False, index=True),
    Column("alert_id", String(128), nullable=False, unique=True),
    Column("added_at", String(40), nullable=False),
)

tickets = Table(
    "tickets",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("incident_id", String(32), nullable=False, unique=True),
    Column("provider", String(16), nullable=False),          # internal | glpi
    Column("external_id", String(64)),
    Column("url", Text),
    Column("title", Text, nullable=False),
    Column("priority", Integer, nullable=False, default=3),   # 1 (très basse) .. 5 (très haute), 6 (majeure)
    Column("status", String(24), nullable=False),             # new | assigned | planned | waiting | solved | closed
    Column("sync_state", String(16), nullable=False),         # synced | pending | error | local
    Column("sync_error", Text),
    Column("content", Text, nullable=False),
    Column("followups_json", Text, nullable=False, default="[]"),
    Column("created_at", String(40), nullable=False),
    Column("updated_at", String(40), nullable=False),
)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


_APPEND_ONLY_SQLITE = [
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log est en ajout seul'); END;""",
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log est en ajout seul'); END;""",
]

_APPEND_ONLY_POSTGRES = [
    """CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_log est en ajout seul'; END; $$ LANGUAGE plpgsql;""",
    "DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;",
    """CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
       FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();""",
]

_engines: dict[str, Engine] = {}
_engines_lock = threading.Lock()


def get_engine(url: str) -> Engine:
    """Retourne (et initialise une fois) le moteur associé à `url`."""
    with _engines_lock:
        engine = _engines.get(url)
        if engine is not None:
            return engine
        connect_args = {}
        if url.startswith("sqlite"):
            connect_args = {"check_same_thread": False, "timeout": 30}
        engine = create_engine(url, future=True, connect_args=connect_args)
        if url.startswith("sqlite"):

            @event.listens_for(engine, "connect")
            def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA foreign_keys=ON")
                cur.close()

        metadata.create_all(engine)
        statements = _APPEND_ONLY_SQLITE if engine.dialect.name == "sqlite" else (
            _APPEND_ONLY_POSTGRES if engine.dialect.name == "postgresql" else []
        )
        with engine.begin() as conn:
            for stmt in statements:
                conn.execute(text(stmt))
        _engines[url] = engine
        return engine


def dispose_engine(url: str) -> None:
    """Ferme le moteur (utile dans les tests)."""
    with _engines_lock:
        engine = _engines.pop(url, None)
    if engine is not None:
        engine.dispose()
