"""Elastic Detection Rules (TOML) -> une règle par document (collection detection_guides).

Le contenu garde la requête (EQL, KQL, ES|QL...) et le guide d'investigation (« note ») :
étapes d'investigation, analyse des faux positifs, réponse et remédiation. Les règles
dépréciées et non « production » sont exclues.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from rag.kb.schema import KBDocument
from rag.kb.text import one_line, truncate_words

LICENSE = "Elastic License 2.0 (ELv2) — © Elasticsearch B.V. ; usage interne autorisé, pas de service géré tiers"
REPO_URL = "https://github.com/elastic/detection-rules/blob/{ref}/{path}"
_SECTION_RE = re.compile(r"^#{2,4}\s+(.+)$", re.MULTILINE)


def _note_sections(note: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    matches = list(_SECTION_RE.finditer(note or ""))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(note)
        sections[m.group(1).strip().lower()] = note[m.end():end].strip()
    return sections


def parse_rule(path: Path, repo: Path, *, ref: str) -> KBDocument | None:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except tomllib.TOMLDecodeError:
        return None
    meta, rule = data.get("metadata", {}), data.get("rule", {})
    if not rule.get("name") or meta.get("maturity", "production") != "production":
        return None
    techniques: list[str] = []
    tactics: list[str] = []
    for threat in rule.get("threat", []) or []:
        if threat.get("tactic", {}).get("name"):
            tactics.append(threat["tactic"]["name"])
        for tech in threat.get("technique", []) or []:
            techniques.append(tech.get("id", ""))
            techniques.extend(s.get("id", "") for s in tech.get("subtechnique", []) or [])
    tags = [str(t) for t in rule.get("tags", []) or []]
    platforms = [t.split(":", 1)[1].strip() for t in tags if t.startswith("OS:")]
    note = rule.get("note", "") or ""
    sections = _note_sections(note)
    steps = next((v for k, v in sections.items() if "investigation steps" in k), "")
    response = next((v for k, v in sections.items() if "response and remediation" in k), "")
    fps = [one_line(x, 300) for x in rule.get("false_positives", []) or []]
    query = (rule.get("query") or "").strip()
    rel = path.relative_to(repo).as_posix()
    lines = [f"Elastic detection rule: {rule['name']}", one_line(rule.get("description"), 700)]
    if techniques or tactics:
        lines.append("MITRE ATT&CK: " + ", ".join([t for t in techniques if t] + tactics))
    if query:
        lines.append(f"Query ({rule.get('language', rule.get('type', ''))}): " + one_line(query, 600))
    if steps:
        lines.append("Investigation steps: " + truncate_words(re.sub(r"\s+", " ", steps), 120))
    if fps:
        lines.append("False positives: " + one_line("; ".join(fps), 300))
    content = [f"# {rule['name']}", "", rule.get("description", "").strip(), "",
               f"**Type** : {rule.get('type', '')} ({rule.get('language', '')}) — **Sévérité** : {rule.get('severity', '')}"
               f" — **Score de risque** : {rule.get('risk_score', '')}  ",
               f"**Index** : {', '.join(rule.get('index', []) or [])}", "", "## Requête", "```", query, "```"]
    if fps:
        content += ["", "## Faux positifs"] + [f"- {x}" for x in fps]
    if note:
        content += ["", note.strip()]
    severity = str(rule.get("severity", "")).lower()
    return KBDocument(
        doc_id=f"elastic:{rule.get('rule_id')}", collection="detection_guides", source="Elastic",
        document_type="detection_rule", title=rule["name"], text="\n".join(lines), content="\n".join(content),
        content_format="markdown", rule_id=rule.get("rule_id"), mitre_ids=techniques, tactics=tactics,
        severity=severity if severity in {"low", "medium", "high", "critical"} else None,
        level=int(rule["risk_score"]) if str(rule.get("risk_score", "")).isdigit() else None,
        platforms=platforms, tags=tags, version=str(meta.get("updated_date", "")).replace("/", "-"),
        source_url=REPO_URL.format(ref=ref, path=rel), updated_at=str(meta.get("updated_date", "")).replace("/", "-"),
        license=LICENSE,
        extra={k: v for k, v in {
            "language": rule.get("language"), "rule_type": rule.get("type"), "index": rule.get("index"),
            "false_positives": fps, "investigation_steps": steps[:4000], "response": response[:3000],
            "integration": meta.get("integration"), "path": rel,
            "references": (rule.get("references") or [])[:8],
        }.items() if v},
    )


def build_documents(repo: Path, *, ref: str) -> list[KBDocument]:
    docs: list[KBDocument] = []
    for path in sorted((repo / "rules").rglob("*.toml")):
        if "_deprecated" in path.parts:
            continue
        doc = parse_rule(path, repo, ref=ref)
        if doc:
            docs.append(doc)
    return docs
