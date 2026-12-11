"""Structure commune des documents de la base de connaissances.

Chaque source (Wazuh, ATT&CK, Sigma, Elastic, Splunk, NIST, procédures) est convertie en
`KBDocument` : un texte indexé (recherche dense et BM25), le contenu d'origine conservé tel quel
(XML d'une règle Wazuh, YAML d'une règle Sigma...) et des métadonnées filtrables.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Collections Qdrant : une par domaine de connaissance.
COLLECTIONS: dict[str, str] = {
    "wazuh_rules": "Règles et décodeurs Wazuh (une règle ou un décodeur par document, XML conservé)",
    "mitre_attack": "MITRE ATT&CK Enterprise : techniques, groupes, logiciels, campagnes, mitigations, composants de données",
    "sigma_rules": "Règles de détection Sigma (une règle par document)",
    "incident_response": "NIST SP 800-61r3 (sections) et procédures de réponse aux incidents",
    "detection_guides": "Elastic Detection Rules, Splunk Security Content (détections et analytic stories)",
}

# Libellés courts affichés par l'interface (les descriptions ci-dessus détaillent le contenu)
COLLECTION_LABELS: dict[str, str] = {
    "wazuh_rules": "Règles Wazuh",
    "mitre_attack": "MITRE ATT&CK",
    "sigma_rules": "Sigma",
    "incident_response": "Réponse aux incidents",
    "detection_guides": "Guides de détection",
}

SEVERITIES = ("informational", "low", "medium", "high", "critical")

_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def normalize_technique(value: str | None) -> str | None:
    if not value:
        return None
    m = _TECH_RE.search(str(value))
    return m.group(0).upper() if m else None


def expand_techniques(values: list[str] | tuple[str, ...] | set[str] | None) -> list[str]:
    """IDs exacts + technique parente (T1110.001 -> T1110.001, T1110) : un filtre sur T1110
    trouve aussi les documents rattachés à ses sous-techniques."""
    out: list[str] = []
    for v in values or []:
        t = normalize_technique(v)
        if not t:
            continue
        for x in (t, t.split(".")[0]):
            if x not in out:
                out.append(x)
    return out


def wazuh_severity(level: int | None) -> str | None:
    """Échelle du tableau de bord Wazuh : 0-6 faible, 7-11 moyenne, 12-14 élevée, 15+ critique."""
    if level is None:
        return None
    if level <= 2:
        return "informational"
    if level <= 6:
        return "low"
    if level <= 11:
        return "medium"
    if level <= 14:
        return "high"
    return "critical"


@dataclass
class KBDocument:
    doc_id: str
    collection: str
    source: str
    document_type: str
    title: str
    text: str
    content: str = ""
    content_format: str = "text"  # xml, yaml, toml, markdown, text
    rule_id: str | None = None
    mitre_ids: list[str] = field(default_factory=list)  # exacts + parents (voir expand_techniques)
    tactics: list[str] = field(default_factory=list)
    severity: str | None = None
    level: int | None = None
    platforms: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    version: str | None = None
    source_url: str | None = None
    updated_at: str | None = None
    license: str = ""
    parent_id: str | None = None
    chunk_index: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.collection not in COLLECTIONS:
            raise ValueError(f"collection inconnue : {self.collection}")
        if self.severity is not None and self.severity not in SEVERITIES:
            self.severity = None
        self.mitre_ids = expand_techniques(self.mitre_ids)
        self.tactics = sorted({t.strip().lower().replace(" ", "-") for t in self.tactics if t and t.strip()})
        self.platforms = sorted({p.strip() for p in self.platforms if p and p.strip()})
        self.tags = list(dict.fromkeys(t.strip() for t in self.tags if t and t.strip()))
        if self.rule_id is not None:
            self.rule_id = str(self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in (None, [], {}, "")}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KBDocument":
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in data.items() if k in known})

    @property
    def mitre_exact(self) -> list[str]:
        exact = [t for t in self.mitre_ids if "." in t]
        parents = {t.split(".")[0] for t in exact}
        return exact + [t for t in self.mitre_ids if "." not in t and t not in parents]
