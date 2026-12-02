"""Enrichissement Threat Intelligence : VirusTotal, AbuseIPDB et abuse.ch (URLhaus, ThreatFox,
MalwareBazaar) (EF-08).

Les indicateurs ne sont pas stockés sous forme d'embeddings : chaque observable exact (IP,
domaine, URL, empreinte) est recherché auprès du service. Les réponses sont normalisées vers un même format
(verdict malicious / suspicious / benign / unknown, score, détails) et mises en
cache en base pour économiser les quotas des offres gratuites.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Callable

import requests
from sqlalchemy import select

from connectors.base import ConnectorError, http_json, to_iso_utc
from evidence.db import get_engine, ti_cache
from gateway.tool_schemas import TiLookupArgs

VERSION = "1.0"

VT_PATHS = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "sha256": "files", "sha1": "files", "md5": "files"}


# ----------------------------------------------------------------- normalisation
def normalize_virustotal(value: str, otype: str, data: dict[str, Any] | None) -> dict[str, Any]:
    if not data:
        return {"source": "virustotal", "value": value, "type": otype, "verdict": "unknown", "found": False,
                "summary": f"VirusTotal : {value} inconnu"}
    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    total = sum(int(v) for v in stats.values()) if stats else 0
    if mal >= 3:
        verdict = "malicious"
    elif mal >= 1 or sus >= 2:
        verdict = "suspicious"
    elif harmless > 0 or total > 0:
        verdict = "benign"
    else:
        verdict = "unknown"
    item = {
        "source": "virustotal",
        "value": value,
        "type": otype,
        "found": True,
        "verdict": verdict,
        "score": mal,
        "detections": f"{mal}/{total}" if total else "0/0",
        "reputation": attrs.get("reputation"),
        "tags": attrs.get("tags", [])[:10],
        "last_analysis": to_iso_utc(attrs.get("last_analysis_date")) if attrs.get("last_analysis_date") else None,
    }
    if attrs.get("as_owner"):
        item["as_owner"] = attrs["as_owner"]
    if attrs.get("country"):
        item["country"] = attrs["country"]
    if attrs.get("meaningful_name"):
        item["file_name"] = attrs["meaningful_name"]
    item["summary"] = f"VirusTotal : {value} — {item['detections']} moteurs malveillants (verdict {verdict})"
    return item


def normalize_abuseipdb(value: str, data: dict[str, Any] | None) -> dict[str, Any]:
    d = (data or {}).get("data") or {}
    if not d:
        return {"source": "abuseipdb", "value": value, "type": "ip", "verdict": "unknown", "found": False,
                "summary": f"AbuseIPDB : {value} inconnu"}
    score = int(d.get("abuseConfidenceScore", 0))
    reports = int(d.get("totalReports", 0))
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else ("benign" if reports == 0 or score < 10 else "unknown")
    item = {
        "source": "abuseipdb",
        "value": value,
        "type": "ip",
        "found": True,
        "verdict": verdict,
        "score": score,
        "total_reports": reports,
        "country": d.get("countryCode"),
        "isp": d.get("isp"),
        "usage_type": d.get("usageType"),
        "last_reported": to_iso_utc(d.get("lastReportedAt")) if d.get("lastReportedAt") else None,
    }
    item["summary"] = f"AbuseIPDB : {value} — score de confiance {score}/100, {reports} signalement(s) (verdict {verdict})"
    return item


def normalize_urlhaus(value: str, otype: str, data: dict[str, Any] | None) -> dict[str, Any]:
    base = {"source": "urlhaus", "value": value, "type": otype}
    status = (data or {}).get("query_status")
    if status != "ok":
        return {**base, "verdict": "unknown", "found": False, "summary": f"URLhaus : {value} absent ({status or 'pas de réponse'})"}
    if otype == "url":
        tags = data.get("tags") or []
        online = data.get("url_status") == "online"
        item = {**base, "found": True, "verdict": "malicious", "threat": data.get("threat"), "url_status": data.get("url_status"),
                "tags": tags[:10], "date_added": data.get("date_added"), "reference": data.get("urlhaus_reference")}
        item["summary"] = (f"URLhaus : {value} répertoriée ({data.get('threat') or 'malware'}, "
                           f"{'en ligne' if online else 'hors ligne'}, étiquettes {', '.join(tags[:5]) or '-'})")
        return item
    if otype in ("domain", "ip"):
        urls = data.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        item = {**base, "found": True, "verdict": "malicious" if urls else "unknown", "url_count": int(data.get("url_count") or len(urls)),
                "online_urls": online, "first_seen": data.get("firstseen"), "reference": data.get("urlhaus_reference"),
                "tags": sorted({t for u in urls for t in (u.get("tags") or [])})[:10]}
        item["summary"] = f"URLhaus : {value} héberge {item['url_count']} URL malveillante(s) dont {online} en ligne"
        return item
    item = {**base, "found": True, "verdict": "malicious", "signature": data.get("signature"), "file_type": data.get("file_type"),
            "first_seen": data.get("firstseen"), "url_count": data.get("url_count")}
    item["summary"] = f"URLhaus : charge utile {value} connue ({data.get('signature') or data.get('file_type') or 'malware'})"
    return item


def normalize_threatfox(value: str, otype: str, data: dict[str, Any] | None) -> dict[str, Any]:
    base = {"source": "threatfox", "value": value, "type": otype}
    rows = (data or {}).get("data") if (data or {}).get("query_status") == "ok" else None
    if not rows or not isinstance(rows, list):
        return {**base, "verdict": "unknown", "found": False, "summary": f"ThreatFox : {value} absent"}
    best = max(rows, key=lambda r: int(r.get("confidence_level") or 0))
    conf = int(best.get("confidence_level") or 0)
    item = {**base, "found": True, "verdict": "malicious" if conf >= 50 else "suspicious", "score": conf,
            "threat_type": best.get("threat_type"), "malware": best.get("malware_printable"), "ioc_type": best.get("ioc_type"),
            "first_seen": best.get("first_seen"), "tags": (best.get("tags") or [])[:10], "reports": len(rows)}
    item["summary"] = (f"ThreatFox : {value} — {best.get('malware_printable') or 'malware'} ({best.get('threat_type')}), "
                       f"confiance {conf}/100")
    return item


def normalize_malwarebazaar(value: str, otype: str, data: dict[str, Any] | None) -> dict[str, Any]:
    base = {"source": "malwarebazaar", "value": value, "type": otype}
    rows = (data or {}).get("data") if (data or {}).get("query_status") == "ok" else None
    if not rows:
        return {**base, "verdict": "unknown", "found": False, "summary": f"MalwareBazaar : {value} absent"}
    s = rows[0]
    item = {**base, "found": True, "verdict": "malicious", "signature": s.get("signature"), "file_type": s.get("file_type"),
            "file_name": s.get("file_name"), "first_seen": s.get("first_seen"), "tags": (s.get("tags") or [])[:10]}
    item["summary"] = f"MalwareBazaar : {value} — {s.get('signature') or 'échantillon malveillant'} ({s.get('file_type')})"
    return item


# ----------------------------------------------------------------------- clients
class AbuseChClient:
    """API abuse.ch (URLhaus, ThreatFox, MalwareBazaar) ; une clé Auth-Key gratuite est exigée
    depuis 2025 (https://auth.abuse.ch/)."""

    URLHAUS = "https://urlhaus-api.abuse.ch/v1"
    THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
    BAZAAR = "https://mb-api.abuse.ch/api/v1/"

    def __init__(self, auth_key: str, timeout: float = 20):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Auth-Key": auth_key, "Accept": "application/json"})

    def urlhaus(self, value: str, otype: str) -> dict[str, Any] | None:
        if otype == "url":
            return http_json(self.session, "POST", f"{self.URLHAUS}/url/", data={"url": value}, timeout=self.timeout)
        if otype in ("domain", "ip"):
            return http_json(self.session, "POST", f"{self.URLHAUS}/host/", data={"host": value}, timeout=self.timeout)
        if otype in ("md5", "sha256"):
            return http_json(self.session, "POST", f"{self.URLHAUS}/payload/", data={f"{otype}_hash": value}, timeout=self.timeout)
        return None

    def threatfox(self, value: str, otype: str) -> dict[str, Any] | None:
        body = {"query": "search_hash", "hash": value} if otype in ("md5", "sha1", "sha256") else \
            {"query": "search_ioc", "search_term": value, "exact_match": True}
        return http_json(self.session, "POST", self.THREATFOX, json=body, timeout=self.timeout)

    def bazaar(self, value: str, otype: str) -> dict[str, Any] | None:
        if otype not in ("md5", "sha1", "sha256"):
            return None
        return http_json(self.session, "POST", self.BAZAAR, data={"query": "get_info", "hash": value}, timeout=self.timeout)


class VirusTotalClient:
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str, timeout: float = 20):
        self.api_key = api_key
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": api_key, "Accept": "application/json"})

    def fetch(self, value: str, otype: str) -> dict[str, Any] | None:
        ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=") if otype == "url" else value
        return http_json(self.session, "GET", f"{self.BASE}/{VT_PATHS[otype]}/{ident}", timeout=self.timeout,
                         expected_404=True)


class AbuseIPDBClient:
    BASE = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str, timeout: float = 20):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Key": api_key, "Accept": "application/json"})

    def fetch(self, value: str) -> dict[str, Any] | None:
        return http_json(self.session, "GET", f"{self.BASE}/check", params={"ipAddress": value, "maxAgeInDays": 90},
                         timeout=self.timeout)


# ------------------------------------------------------------------------- cache
class TICache:
    def __init__(self, db_url: str, ttl_s: int = 86400):
        self.engine = get_engine(db_url)
        self.ttl_s = ttl_s

    @staticmethod
    def key(provider: str, value: str) -> str:
        return f"{provider}:{value.strip().lower()}"[:256]

    def get(self, provider: str, value: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(select(ti_cache).where(ti_cache.c.key == self.key(provider, value))).mappings().first()
        if not row or time.time() - row["fetched_at"] > self.ttl_s:
            return None
        return json.loads(row["response_json"])

    def put(self, provider: str, value: str, item: dict[str, Any]) -> None:
        k = self.key(provider, value)
        with self.engine.begin() as conn:
            conn.execute(ti_cache.delete().where(ti_cache.c.key == k))
            conn.execute(ti_cache.insert().values(key=k, provider=provider, value=value[:512],
                                                  response_json=json.dumps(item, ensure_ascii=False),
                                                  fetched_at=time.time()))


# ----------------------------------------------------------------------- service
class ThreatIntelService:
    VERSION = VERSION

    # types d'observables acceptés par chaque fournisseur
    SUPPORTS = {"abuseipdb": {"ip"}, "urlhaus": {"url", "domain", "ip", "md5", "sha256"},
                "threatfox": {"ip", "domain", "url", "md5", "sha1", "sha256"}, "malwarebazaar": {"md5", "sha1", "sha256"}}

    def __init__(self, *, virustotal: VirusTotalClient | None, abuseipdb: AbuseIPDBClient | None,
                 cache: TICache | None = None, abusech: AbuseChClient | None = None):
        self.providers: dict[str, Callable[[str, str], dict[str, Any]]] = {}
        if virustotal is not None:
            self.providers["virustotal"] = lambda v, t: normalize_virustotal(v, t, virustotal.fetch(v, t))
        if abuseipdb is not None:
            self.providers["abuseipdb"] = lambda v, t: normalize_abuseipdb(v, abuseipdb.fetch(v))
        if abusech is not None:
            self.providers["urlhaus"] = lambda v, t: normalize_urlhaus(v, t, abusech.urlhaus(v, t))
            self.providers["threatfox"] = lambda v, t: normalize_threatfox(v, t, abusech.threatfox(v, t))
            self.providers["malwarebazaar"] = lambda v, t: normalize_malwarebazaar(v, t, abusech.bazaar(v, t))
        self.cache = cache

    @classmethod
    def supports(cls, provider: str, otype: str) -> bool:
        return otype in cls.SUPPORTS.get(provider, {otype})

    def lookup(self, args: TiLookupArgs) -> dict[str, Any]:
        otype = args.type.value
        items: list[dict[str, Any]] = []
        errors: dict[str, str] = {}
        for provider in args.providers:
            if not self.supports(provider, otype):
                continue
            fn = self.providers.get(provider)
            if fn is None:
                errors[provider] = "clé d'API non configurée"
                continue
            cached = self.cache.get(provider, args.value) if self.cache else None
            if cached is not None:
                items.append(dict(cached, cached=True))
                continue
            try:
                item = fn(args.value, otype)
            except ConnectorError as exc:
                errors[provider] = str(exc)
                continue
            item["raw_ref"] = f"{provider}:{args.value}"
            if self.cache:
                self.cache.put(provider, args.value, item)
            items.append(item)
        if not items and errors and len(errors) == len([p for p in args.providers if self.supports(p, otype)]):
            raise ConnectorError("aucune source de TI disponible : " + "; ".join(f"{k}: {v}" for k, v in errors.items()),
                                 transient=any("quota" in v or "indisponible" in v for v in errors.values()))
        return {"items": items, "meta": {"queried": args.value, "errors": errors}}
