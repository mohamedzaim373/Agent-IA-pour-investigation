"""File des alertes (EF-01).

Les alertes arrivent par quatre chemins :
  - webhook Wazuh (POST /api/alerts/wazuh, intégration custom-ai-investigator) ;
  - synchronisation avec l'indexeur (POST /api/alerts/sync : wazuh-alerts-* récentes) ;
  - alerte Wazuh collée ou saisie manuelle par l'analyste (POST /api/alerts) ;
  - lancement direct d'une investigation (l'alerte est alors enregistrée et liée).

Chaque alerte est validée (agent.entities.normalize_alert) puis conservée avec sa forme
brute, ses champs de tri et l'investigation qui la traite.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from agent.entities import normalize_alert
from evidence.db import alerts as alerts_t
from evidence.db import get_engine, investigations, utcnow
from gateway.hashing import canonical_json, hash_obj


def _alert_id(raw: dict[str, Any], item: dict[str, Any]) -> str:
    src = raw.get("_source", raw)
    if src.get("manual"):
        return f"MAN-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    ref = raw.get("_id") or src.get("id") or item.get("raw_ref")
    return str(ref) if ref else f"ALR-{hash_obj(raw)[:12]}"


def describe(raw: dict[str, Any]) -> dict[str, Any]:
    """Champs de tri d'une alerte brute (lève AlertFormatError si elle est invalide)."""
    item = normalize_alert(raw)
    rule = item.get("rule") or {}
    mitre = rule.get("mitre") or []
    return {
        "item": item,
        "timestamp": item.get("timestamp"),
        "rule_id": None if rule.get("id") in (None, "manual") else str(rule.get("id")),
        "level": int(rule.get("level") or 0),
        "description": str(rule.get("description") or item.get("summary") or "Alerte"),
        "host": item.get("host"),
        "agent_ip": item.get("host_ip"),
        "mitre": [str(m) for m in mitre] if isinstance(mitre, list) else [],
    }


class AlertQueue:
    def __init__(self, db_url: str):
        self.engine = get_engine(db_url)

    # -------------------------------------------------------------- écriture
    def add(self, raw: dict[str, Any], *, source: str, created_by: str | None = None,
            scenario_id: str | None = None) -> tuple[dict[str, Any], bool]:
        """Enregistre l'alerte ; renvoie (alerte, créée). Une alerte déjà connue n'est pas dupliquée."""
        d = describe(raw)
        alert_id = _alert_id(raw, d["item"])
        existing = self.get(alert_id)
        if existing is not None:
            return existing, False
        with self.engine.begin() as conn:
            conn.execute(alerts_t.insert().values(
                id=alert_id, received_at=utcnow(), source=source, timestamp=d["timestamp"], rule_id=d["rule_id"],
                level=d["level"], description=d["description"][:1000], host=d["host"], agent_ip=d["agent_ip"],
                mitre_json=json.dumps(d["mitre"]), raw_json=canonical_json(raw), status="new",
                scenario_id=scenario_id, created_by=created_by,
            ))
        return self.get(alert_id), True  # type: ignore[return-value]

    def link(self, alert_id: str, investigation_id: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(alerts_t.update().where(alerts_t.c.id == alert_id)
                         .values(status="investigating", investigation_id=investigation_id))

    def dismiss(self, alert_id: str, analyst_id: str) -> bool:
        with self.engine.begin() as conn:
            res = conn.execute(alerts_t.update().where((alerts_t.c.id == alert_id) & (alerts_t.c.status == "new"))
                               .values(status="dismissed", created_by=analyst_id))
        return res.rowcount > 0

    def sync(self, siem: Any, *, level_min: int = 0, hours: int = 24, limit: int = 200,
             analyst_id: str | None = None, ingest: Any = None) -> dict[str, Any]:
        """Importe les alertes récentes du SIEM (lecture seule de wazuh-alerts-*).
        `ingest` : chaîne automatique (rattachement aux incidents) ; sinon simple ajout à la file."""
        docs = siem.recent_alerts(level_min=level_min, hours=hours, limit=limit)
        docs = sorted(docs, key=lambda d: str((d.get("_source", d)).get("timestamp") or ""))
        added, invalid = 0, 0
        for doc in docs:
            try:
                if ingest is not None:
                    created = ingest(doc, source="wazuh_sync", created_by=analyst_id or "system")["created"]
                else:
                    _, created = self.add(doc, source="wazuh_sync", created_by=analyst_id)
                added += int(created)
            except ValueError:
                invalid += 1
        return {"fetched": len(docs), "added": added, "invalid": invalid}

    # --------------------------------------------------------------- lecture
    def get(self, alert_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(alerts_t).where(alerts_t.c.id == alert_id)).mappings().first()
        return self._rows([dict(row)])[0] if row else None

    def by_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(alerts_t).where(alerts_t.c.investigation_id == investigation_id)).mappings().first()
        return self._rows([dict(row)])[0] if row else None

    def list(self, *, level_min: int = 0, host: str | None = None, q: str | None = None,
             status: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        stmt = select(alerts_t).where(alerts_t.c.level >= level_min)
        if host:
            stmt = stmt.where(alerts_t.c.host == host)
        stmt = stmt.order_by(alerts_t.c.timestamp.desc(), alerts_t.c.received_at.desc()).limit(limit)
        with self.engine.connect() as conn:
            rows = [dict(r) for r in conn.execute(stmt).mappings().all()]
        out = self._rows(rows)
        if q:
            needle = q.lower()
            out = [a for a in out if needle in " ".join(str(a.get(k) or "") for k in
                                                       ("id", "description", "host", "agent_ip", "rule_id")).lower()]
        if status:
            out = [a for a in out if a["status"] == status]
        return out

    def _rows(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        inv_ids = [r["investigation_id"] for r in rows if r.get("investigation_id")]
        statuses: dict[str, str] = {}
        if inv_ids:
            with self.engine.connect() as conn:
                for r in conn.execute(select(investigations.c.id, investigations.c.status)
                                      .where(investigations.c.id.in_(inv_ids))):
                    statuses[r.id] = r.status
        out = []
        for r in rows:
            status = r["status"]
            inv_status = statuses.get(r.get("investigation_id") or "")
            if inv_status in {"completed", "stopped", "error"}:
                status = "investigated"
            out.append({
                "id": r["id"], "received_at": r["received_at"], "source": r["source"], "timestamp": r["timestamp"],
                "rule_id": r["rule_id"], "level": r["level"], "description": r["description"], "host": r["host"],
                "agent_ip": r["agent_ip"], "mitre": json.loads(r["mitre_json"] or "[]"),
                "raw": json.loads(r["raw_json"]), "status": status, "investigation_id": r["investigation_id"],
                "scenario_id": r["scenario_id"], "created_by": r["created_by"],
            })
        return out
