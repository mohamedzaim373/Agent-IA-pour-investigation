"""Règles Sigma (YAML) -> une règle par document.

Champs repris : titre, description, source de journaux (logsource), logique de détection
(conservée en YAML), faux positifs, niveau, statut, références ATT&CK (tags attack.txxxx).
Le contenu du document est le fichier YAML d'origine.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from rag.kb.schema import KBDocument
from rag.kb.text import one_line

LICENSE = "Detection Rule License (DRL) 1.1 — © SigmaHQ et les auteurs de chaque règle (attribution obligatoire)"
REPO_URL = "https://github.com/SigmaHQ/sigma/blob/{ref}/{path}"
_TECH_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
PLATFORMS = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "azure": "Azure", "aws": "AWS", "gcp": "GCP",
             "m365": "Office 365", "okta": "Okta", "github": "GitHub", "zeek": "Zeek"}
RULE_SETS = {"rules": "generic", "rules-emerging-threats": "emerging_threat", "rules-threat-hunting": "threat_hunting",
             "rules-placeholder": "placeholder", "rules-compliance": "compliance", "rules-dfir": "dfir"}


def _flatten_detection(detection: Any, max_values: int = 40) -> list[str]:
    """Valeurs recherchées par la règle (pour BM25 : commandes, chemins, event IDs)."""
    values: list[str] = []

    def walk(node: Any, key: str = "") -> None:
        if len(values) >= max_values:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if k != "condition":
                    walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif node is not None:
            field = key.split("|")[0]
            values.append(f"{field}={node}" if field and not field.startswith("selection") else str(node))

    walk(detection)
    return values


def parse_rule(path: Path, root: Path, *, ref: str, updated_at: str | None) -> list[KBDocument]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        parts = [d for d in yaml.safe_load_all(raw) if isinstance(d, dict)]
    except yaml.YAMLError:
        return []
    docs: list[KBDocument] = []
    rel = path.relative_to(root).as_posix()
    rule_set = RULE_SETS.get(rel.split("/")[0], "generic")
    for i, rule in enumerate(parts):
        if not rule.get("title") or not (rule.get("detection") or rule.get("correlation")):
            continue
        status = str(rule.get("status", "")).lower()
        if status in {"deprecated", "unsupported"}:
            continue
        tags = [str(t) for t in rule.get("tags", []) or []]
        techniques = [m.group(1).upper() for t in tags if (m := _TECH_TAG.match(t))]
        tactics = [t.split(".", 1)[1] for t in tags if t.lower().startswith("attack.") and not _TECH_TAG.match(t)
                   and not re.match(r"attack\.[gs]\d{4}", t, re.I)]
        logsource = rule.get("logsource") or {}
        fps = [str(x) for x in (rule.get("falsepositives") or []) if x]
        level = str(rule.get("level", "")).lower()
        detection = rule.get("detection") or {}
        condition = detection.get("condition") if isinstance(detection, dict) else None
        ls_text = ", ".join(f"{k}={v}" for k, v in logsource.items() if k in {"product", "category", "service"})
        lines = [f"Sigma rule: {rule['title']}", one_line(rule.get("description"), 800)]
        if ls_text:
            lines.append(f"Log source: {ls_text}")
        if techniques or tactics:
            lines.append("MITRE ATT&CK: " + ", ".join(techniques + tactics))
        values = _flatten_detection(detection)
        if values:
            lines.append("Detection: " + one_line("; ".join(values), 900))
        if condition:
            lines.append(f"Condition: {one_line(str(condition), 200)}")
        if fps:
            lines.append("False positives: " + one_line("; ".join(fps), 300))
        rid = str(rule.get("id") or f"{rel}#{i}")
        docs.append(KBDocument(
            doc_id=f"sigma:{rid}", collection="sigma_rules", source="Sigma",
            document_type="sigma_rule" if rule.get("detection") else "sigma_correlation",
            title=str(rule["title"]), text="\n".join(lines), content=raw if len(parts) == 1 else yaml.safe_dump(rule, sort_keys=False, allow_unicode=True),
            content_format="yaml", rule_id=rid, mitre_ids=techniques, tactics=tactics,
            severity=level if level in _SIGMA_LEVELS else None,
            platforms=[PLATFORMS.get(str(logsource["product"]).lower(), str(logsource["product"]))] if logsource.get("product") else [],
            tags=tags,
            version=str(rule.get("modified") or rule.get("date") or ""), source_url=REPO_URL.format(ref=ref, path=rel),
            updated_at=str(rule.get("modified") or rule.get("date") or updated_at or ""), license=LICENSE,
            extra={k: v for k, v in {
                "status": status, "logsource": {k: str(v) for k, v in logsource.items()}, "falsepositives": fps,
                "author": str(rule.get("author", "")), "rule_set": rule_set, "path": rel,
                "references": [str(r) for r in (rule.get("references") or [])][:8],
            }.items() if v},
        ))
    return docs


def build_documents(repo: Path, *, ref: str, updated_at: str | None) -> list[KBDocument]:
    docs: list[KBDocument] = []
    for folder in RULE_SETS:
        base = repo / folder
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.yml")):
            docs.extend(parse_rule(path, repo, ref=ref, updated_at=updated_at))
    seen: set[str] = set()
    unique = []
    for d in docs:
        if d.doc_id not in seen:
            seen.add(d.doc_id)
            unique.append(d)
    return unique
