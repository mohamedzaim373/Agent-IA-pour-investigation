"""Contrôle réel de l'état des connecteurs de la passerelle (écran Paramètres, en-tête).

Chaque contrôle mesure sa latence et ne consomme aucun quota : ping de l'indexeur
Wazuh et de MISP, liste des modèles pour Groq et Ollama, présence des clés pour les
services de TI (une requête de réputation coûterait un appel du quota gratuit).
Les résultats sont gardés quelques secondes pour ne pas solliciter les services à
chaque rafraîchissement de l'interface.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

import requests
from sqlalchemy import text

from evidence.db import utcnow

CACHE_S = 15


class HealthChecker:
    def __init__(self, investigator: Any, tickets: Any = None, ticketing_error: str | None = None):
        self.tickets, self.ticketing_error = tickets, ticketing_error
        self.inv = investigator
        self._cache: tuple[float, list[dict[str, Any]]] | None = None
        self._lock = threading.Lock()

    def _probe(self, name: str, role: str, fn: Callable[[], str]) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            detail = fn()
            status = "ok"
            if detail.startswith("!"):
                status, detail = "degraded", detail[1:]
            elif detail.startswith("x"):
                status, detail = "offline", detail[1:]
        except Exception as exc:  # un connecteur en panne ne casse pas le contrôle des autres
            status, detail = "offline", f"{type(exc).__name__}: {str(exc)[:160]}"
        return {"name": name, "role": role, "status": status, "detail": detail,
                "latency_ms": round((time.perf_counter() - started) * 1000, 1), "last_check": utcnow()}

    def check(self, force: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            if not force and self._cache and time.monotonic() - self._cache[0] < CACHE_S:
                return self._cache[1]
        s = self.inv.settings
        sim = s.backend == "simulation"
        results = [
            self._probe("Base de données", "Investigations, preuves et journal d'audit chaîné", self._db),
            self._probe("Wazuh", "SIEM : alertes et journaux (wazuh-alerts-*, wazuh-archives-*)", self._wazuh),
            self._probe("MISP", "Base d'IOC interne (lecture seule)", self._misp),
            self._probe("VirusTotal", "Réputation des fichiers, domaines et IP (externe, liste blanche)",
                        lambda: self._ti_key(s.virustotal_api_key, sim)),
            self._probe("AbuseIPDB", "Réputation des adresses IP (externe, liste blanche)",
                        lambda: self._ti_key(s.abuseipdb_api_key, sim)),
            self._probe("ATT&CK (RAG)", "Base MITRE ATT&CK et recherche hybride", self._rag),
            self._probe("Base de connaissances (Qdrant)", "Wazuh, ATT&CK, Sigma, Elastic, Splunk, NIST : recherche hybride",
                        self._kb),
            self._probe("CISA KEV / NVD", "Vulnérabilités exploitées activement et CVSS (recherches exactes)", self._kev),
            self._probe("abuse.ch", "URLhaus, ThreatFox, MalwareBazaar (externe, liste blanche)",
                        lambda: self._ti_key(s.abusech_auth_key, sim)),
            self._probe(f"LLM ({s.llm_provider})", "Raisonnement de l'agent (planification, rapport)", self._llm),
        ]
        if self.tickets is not None:
            results.append(self._probe("Ticketing", "Tickets SOC ouverts pour chaque incident (GLPI ou interne)",
                                       self._ticketing))
        if s.auth_mode in {"keycloak", "mixed"}:
            results.append(self._probe("Keycloak", f"Authentification des analystes (realm {s.keycloak_realm}, OpenID Connect)",
                                       self._keycloak))
        with self._lock:
            self._cache = (time.monotonic(), results)
        return results

    # ------------------------------------------------------------- contrôles
    def _db(self) -> str:
        with self.inv.store.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return f"{self.inv.store.engine.dialect.name}, {self.inv.audit.count()} entrées d'audit"

    def _wazuh(self) -> str:
        info = self.inv.siem().ping()
        if self.inv.settings.backend == "simulation":
            return f"laboratoire simulé : {info['events']} événements, {info['alerts']} alertes"
        return f"indexeur {info.get('cluster') or '?'} (OpenSearch {info.get('version') or '?'})"

    def _misp(self) -> str:
        s = self.inv.settings
        if s.backend == "simulation":
            lab = self.inv.lab_backend()
            return f"laboratoire simulé : {len(lab.misp)} IOC"
        if not s.misp_key:
            return "xclé MISP_KEY absente"
        from connectors.misp import MispConnector

        return f"version {MispConnector(s.misp_url, s.misp_key, s.misp_verify_tls).ping().get('version') or '?'}"

    @staticmethod
    def _ti_key(key: str, simulation: bool) -> str:
        if simulation:
            return "laboratoire simulé (réponses enregistrées)"
        return "clé configurée (non testée : préserve le quota)" if key else "xclé d'API absente"

    def _rag(self) -> str:
        rag = self.inv.rag
        return f"{len(rag.techniques)} techniques, {rag.kb_version}, {rag.embedder_name}"

    def _kb(self) -> str:
        kb = self.inv.kb
        if kb is None:
            return "xdésactivée (KB_ENABLED=false)"
        st = kb.stats()
        indexed = sum(c["indexed"] for c in st["collections"].values())
        total = sum(c["documents"] for c in st["collections"].values())
        if st["status"] == "indexing":
            done = sum(p.get("done", 0) for p in (st.get("progress") or {}).values())
            return f"!indexation en cours ({done}/{total} documents)"
        if st["status"] in {"missing", "no_corpus", "error"}:
            return f"!index {st['status']} : recherche lexicale de secours sur {total} documents"
        return f"{indexed} documents indexés ({st['backend']}, {st['encoder']}, reranker {st['reranker']})" + (
            " — corpus plus récent que l'index" if st["status"] == "outdated" else "")

    def _kev(self) -> str:
        st = self.inv.vuln_intel.stats()
        return (f"KEV {st['kev']['catalog_version']} ({st['kev']['count']} CVE), {st['nvd']['count']} fiches NVD"
                + (", API NVD activée" if st["nvd"]["online"] else ""))

    def _keycloak(self) -> str:
        s = self.inv.settings
        base = (s.keycloak_internal_url or s.keycloak_url).rstrip("/")
        resp = requests.get(f"{base}/realms/{s.keycloak_realm}/.well-known/openid-configuration", timeout=5,
                            verify=s.keycloak_verify_tls)
        resp.raise_for_status()
        issuer = resp.json().get("issuer")
        if issuer != s.keycloak_issuer:
            return f"!émetteur {issuer} différent de l'attendu {s.keycloak_issuer} (vérifier KEYCLOAK_URL)"
        return f"realm {s.keycloak_realm} joignable, émetteur {issuer}"

    def _ticketing(self) -> str:
        if self.ticketing_error:
            return f"xGLPI mal configuré, tickets gérés dans l'application : {self.ticketing_error}"
        info = self.tickets.provider.ping()
        if info.get("provider") == "glpi":
            return f"GLPI {info.get('url')} (compte {info.get('user') or '?'}, entité {info.get('entity') or '?'})"
        return "tickets gérés dans l'application (TICKETING=internal)"

    def _llm(self) -> str:
        s = self.inv.settings
        if s.llm_provider == "offline":
            return "modèle de référence à règles (local)"
        if s.llm_provider == "ollama":
            resp = requests.get(s.ollama_url.rstrip("/") + "/api/tags", timeout=5)
            resp.raise_for_status()
            names = [m.get("name") for m in resp.json().get("models", [])]
            return f"{s.ollama_model} disponible" if s.ollama_model in names else f"!modèle {s.ollama_model} absent ({len(names)} modèles)"
        if s.llm_provider == "groq":
            if not s.groq_api_key:
                return "!clé GROQ_API_KEY absente : raisonnement à base de règles (hors ligne)"
            resp = requests.get(s.groq_base_url.rstrip("/") + "/models", timeout=5,
                                headers={"Authorization": f"Bearer {s.groq_api_key}"})
            if resp.status_code in (401, 403):
                return "xclé refusée par Groq"
            resp.raise_for_status()
            return f"{s.groq_model} (API, données pseudonymisées)"
        return f"xfournisseur inconnu : {s.llm_provider}"
