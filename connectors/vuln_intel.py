"""Renseignement sur les vulnérabilités : CISA KEV et NVD, en recherches exactes (pas d'embeddings).

- KEV : catalogue chargé dans la table `kev_catalog` depuis l'instantané versionné
  (knowledge/ti/kev.jsonl.gz, miroir GitHub officiel de la CISA) ; mise à jour par
  `python -m rag.kb fetch --only kev && python -m rag.kb ti`.
- NVD : fiches des CVE KEV dans `cve_records` (instantané) ; pour une autre CVE, l'API NVD 2.0
  est interrogée à la demande (si KB_NVD_ONLINE=true), avec cache et respect de la limite publique.
- Priorité : combinaison KEV (exploitation avérée, usage par des rançongiciels) et CVSS.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
"""

from __future__ import annotations

import gzip
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

import requests
from sqlalchemy import func, select

from connectors.base import ConnectorError
from evidence.db import cve_records, get_engine, kev_catalog
from rag.kb.build import trim_nvd_record
from rag.kb.paths import TI_DIR

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VERSION = "1.0"


def _read_jsonl_gz(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def priority(kev: dict[str, Any] | None, cvss_score: float | None) -> tuple[str, str]:
    score = cvss_score or 0.0
    if kev and (kev.get("ransomware") == "Known" or score >= 9.0):
        return "critical", "exploitée activement (KEV)" + (", utilisée par des rançongiciels" if kev.get("ransomware") == "Known" else f", CVSS {score}")
    if kev:
        return "high", "exploitée activement (catalogue KEV de la CISA)"
    if score >= 9.0:
        return "high", f"CVSS {score} (critique), pas d'exploitation connue dans KEV"
    if score >= 7.0:
        return "medium", f"CVSS {score}, pas d'exploitation connue dans KEV"
    if score > 0:
        return "low", f"CVSS {score}"
    return "unknown", "aucune donnée de sévérité"


class VulnIntel:
    VERSION = VERSION

    def __init__(self, db_url: str, *, ti_dir: Path = TI_DIR, online: bool = False, api_key: str = "",
                 timeout: float = 20, cache_ttl_s: int = 7 * 86400):
        self.engine = get_engine(db_url)
        self.ti_dir = ti_dir
        self.online = online
        self.api_key = api_key
        self.timeout = timeout
        self.cache_ttl_s = cache_ttl_s
        self._last_call = 0.0
        self._lock = threading.Lock()
        self.manifest = json.loads((ti_dir / "manifest.json").read_text(encoding="utf-8")) if (ti_dir / "manifest.json").exists() else {}
        self.sync_snapshot()

    # --- chargement des instantanés ---
    def sync_snapshot(self, force: bool = False) -> dict[str, Any]:
        version = (self.manifest.get("kev") or {}).get("catalog_version") or "unknown"
        with self.engine.begin() as conn:
            current = conn.execute(select(kev_catalog.c.catalog_version).limit(1)).scalar()
            count = conn.execute(select(func.count()).select_from(kev_catalog)).scalar() or 0
            if force or current != version or count == 0:
                rows = _read_jsonl_gz(self.ti_dir / "kev.jsonl.gz")
                if rows:
                    conn.execute(kev_catalog.delete())
                    conn.execute(kev_catalog.insert(), [{
                        "cve_id": r["cveID"].upper(), "vendor": r.get("vendorProject"), "product": r.get("product"),
                        "name": r.get("vulnerabilityName"), "date_added": r.get("dateAdded"), "due_date": r.get("dueDate"),
                        "ransomware": r.get("knownRansomwareCampaignUse"), "required_action": r.get("requiredAction"),
                        "description": r.get("shortDescription"), "notes": r.get("notes"),
                        "cwes_json": json.dumps(r.get("cwes") or []), "catalog_version": version} for r in rows])
            snap = conn.execute(select(func.count()).select_from(cve_records).where(cve_records.c.source == "nvd-snapshot")).scalar() or 0
            if force or snap == 0:
                rows = _read_jsonl_gz(self.ti_dir / "nvd.jsonl.gz")
                if rows:
                    conn.execute(cve_records.delete().where(cve_records.c.source == "nvd-snapshot"))
                    existing = {r[0] for r in conn.execute(select(cve_records.c.cve_id))}
                    now = time.time()
                    conn.execute(cve_records.insert(), [self._row(r, "nvd-snapshot", now) for r in rows if r["id"] not in existing])
        return self.stats()

    @staticmethod
    def _row(r: dict[str, Any], source: str, now: float) -> dict[str, Any]:
        cvss = r.get("cvss") or {}
        return {"cve_id": r["id"].upper(), "published": r.get("published"), "last_modified": r.get("last_modified"),
                "status": r.get("status"), "cvss_version": cvss.get("version"), "cvss_score": cvss.get("score"),
                "cvss_severity": cvss.get("severity"), "cvss_vector": cvss.get("vector"),
                "cwe_json": json.dumps(r.get("cwe") or []), "description": r.get("description"),
                "references_json": json.dumps(r.get("references") or []), "source": source, "fetched_at": now}

    # --- recherches ---
    def kev(self, cve_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(kev_catalog).where(kev_catalog.c.cve_id == cve_id.upper())).mappings().first()
        if not row:
            return None
        return {"cve": row["cve_id"], "vendor": row["vendor"], "product": row["product"], "name": row["name"],
                "date_added": row["date_added"], "due_date": row["due_date"], "ransomware": row["ransomware"],
                "required_action": row["required_action"], "description": row["description"], "notes": row["notes"],
                "cwes": json.loads(row["cwes_json"] or "[]"), "catalog_version": row["catalog_version"]}

    def nvd(self, cve_id: str, allow_online: bool | None = None) -> dict[str, Any] | None:
        cve_id = cve_id.upper()
        with self.engine.connect() as conn:
            row = conn.execute(select(cve_records).where(cve_records.c.cve_id == cve_id)).mappings().first()
        fresh = row and (row["source"] == "nvd-snapshot" or time.time() - row["fetched_at"] < self.cache_ttl_s)
        if not fresh and (self.online if allow_online is None else allow_online):
            fetched = self._fetch_nvd(cve_id)
            if fetched:
                with self.engine.begin() as conn:
                    conn.execute(cve_records.delete().where(cve_records.c.cve_id == cve_id))
                    conn.execute(cve_records.insert().values(**self._row(fetched, "nvd-api", time.time())))
                with self.engine.connect() as conn:
                    row = conn.execute(select(cve_records).where(cve_records.c.cve_id == cve_id)).mappings().first()
        if not row:
            return None
        return {"cve": row["cve_id"], "published": row["published"], "last_modified": row["last_modified"],
                "status": row["status"], "description": row["description"],
                "cvss": {"version": row["cvss_version"], "score": row["cvss_score"], "severity": row["cvss_severity"],
                         "vector": row["cvss_vector"]},
                "cwe": json.loads(row["cwe_json"] or "[]"), "references": json.loads(row["references_json"] or "[]"),
                "source": row["source"], "url": f"https://nvd.nist.gov/vuln/detail/{row['cve_id']}"}

    def _fetch_nvd(self, cve_id: str) -> dict[str, Any] | None:
        with self._lock:
            wait = (0.7 if self.api_key else 6.0) - (time.time() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.time()
            try:
                resp = requests.get(NVD_URL, params={"cveId": cve_id}, timeout=self.timeout,
                                    headers={"apiKey": self.api_key} if self.api_key else {})
            except requests.RequestException as exc:
                raise ConnectorError(f"NVD indisponible : {type(exc).__name__}", transient=True) from exc
        if resp.status_code in (403, 429, 503):
            raise ConnectorError(f"NVD : limite de requêtes ou service indisponible ({resp.status_code})", transient=True)
        if resp.status_code != 200:
            raise ConnectorError(f"NVD : réponse {resp.status_code}")
        vulns = resp.json().get("vulnerabilities") or []
        return trim_nvd_record(vulns[0]) if vulns else None

    def lookup(self, cve_id: str, allow_online: bool | None = None) -> dict[str, Any]:
        cve_id = cve_id.strip().upper()
        if not CVE_RE.match(cve_id):
            raise ConnectorError(f"identifiant CVE invalide : {cve_id}")
        kev = self.kev(cve_id)
        errors: dict[str, str] = {}
        try:
            nvd = self.nvd(cve_id, allow_online)
        except ConnectorError as exc:
            nvd, errors["nvd"] = None, str(exc)
        score = (nvd or {}).get("cvss", {}).get("score")
        prio, why = priority(kev, score)
        parts = [cve_id]
        if nvd and score is not None:
            parts.append(f"CVSS {score} ({(nvd['cvss'].get('severity') or '').lower()}, v{nvd['cvss'].get('version')})")
        if kev:
            parts.append(f"KEV depuis le {kev['date_added']} (échéance {kev['due_date']})"
                         + (" — utilisée par des rançongiciels" if kev.get("ransomware") == "Known" else ""))
        else:
            parts.append("absente du catalogue KEV")
        if not nvd:
            parts.append("fiche NVD non disponible localement")
        return {"cve": cve_id, "kev": kev, "nvd": nvd, "priority": prio, "priority_reason": why,
                "in_kev": bool(kev), "summary": " — ".join(parts), "errors": errors,
                "sources": [s for s, ok in (("CISA KEV", kev), ("NVD", nvd)) if ok]}

    def search_kev(self, query: str = "", vendor: str = "", limit: int = 50) -> list[dict[str, Any]]:
        stmt = select(kev_catalog)
        if vendor:
            stmt = stmt.where(func.lower(kev_catalog.c.vendor) == vendor.lower())
        if query:
            q = f"%{query.lower()}%"
            stmt = stmt.where(func.lower(kev_catalog.c.name).like(q) | func.lower(kev_catalog.c.product).like(q)
                              | func.lower(kev_catalog.c.cve_id).like(q))
        stmt = stmt.order_by(kev_catalog.c.date_added.desc()).limit(limit)
        with self.engine.connect() as conn:
            return [dict(r) for r in conn.execute(stmt).mappings()]

    def stats(self) -> dict[str, Any]:
        with self.engine.connect() as conn:
            kev_n = conn.execute(select(func.count()).select_from(kev_catalog)).scalar() or 0
            ransom = conn.execute(select(func.count()).select_from(kev_catalog).where(kev_catalog.c.ransomware == "Known")).scalar() or 0
            version = conn.execute(select(kev_catalog.c.catalog_version).limit(1)).scalar()
            latest = conn.execute(select(func.max(kev_catalog.c.date_added))).scalar()
            nvd_n = conn.execute(select(func.count()).select_from(cve_records)).scalar() or 0
            api_n = conn.execute(select(func.count()).select_from(cve_records).where(cve_records.c.source == "nvd-api")).scalar() or 0
        return {"kev": {"count": kev_n, "ransomware_known": ransom, "catalog_version": version, "latest_added": latest},
                "nvd": {"count": nvd_n, "from_api": api_n, "online": self.online},
                "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD."}

    def enrich_vulnerabilities(self, vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Ajoute KEV et priorité aux vulnérabilités d'un hôte (wazuh-states-vulnerabilities-*)."""
        out = []
        for v in vulns:
            cve = v.get("cve")
            kev = self.kev(cve) if cve else None
            score = v.get("score")
            if score is None and cve:
                nvd = self.nvd(cve, allow_online=False)
                score = (nvd or {}).get("cvss", {}).get("score")
            prio, why = priority(kev, score)
            out.append({**v, "score": score, "in_kev": bool(kev), "kev_due_date": (kev or {}).get("due_date"),
                        "ransomware": (kev or {}).get("ransomware"), "priority": prio, "priority_reason": why})
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
        return sorted(out, key=lambda x: (order.get(x["priority"], 5), -(x.get("score") or 0)))
