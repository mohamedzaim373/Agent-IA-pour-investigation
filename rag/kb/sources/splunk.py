"""Splunk Security Content -> détections et analytic stories (collection detection_guides).

Une détection par document (description, sources de données, recherche SPL, mise en œuvre,
faux positifs connus, ATT&CK) ; une analytic story par document (récit, scénario
d'investigation, détections associées et techniques couvertes).
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from rag.kb.schema import KBDocument
from rag.kb.text import one_line

LICENSE = "Apache-2.0 — © Splunk Inc. (Splunk Security Content)"
REPO_URL = "https://github.com/splunk/security_content/blob/{ref}/{path}"


def _load(path: Path) -> dict[str, Any] | None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None


def _platforms(d: dict[str, Any]) -> list[str]:
    """Plateforme déduite des sources de données (Sysmon, Windows Event Log, Linux, macOS)."""
    text = " ".join(map(str, d.get("data_source", []) or [])) + " " + str(d.get("name", ""))
    out = []
    if "Linux" in text or "linux" in text:
        out.append("Linux")
    if "Windows" in text or "Sysmon EventID" in text or "Powershell" in text:
        out.append("Windows")
    if "macOS" in text or "osquery" in text.lower() and "mac" in text.lower():
        out.append("macOS")
    return out


def build_documents(repo: Path, *, ref: str) -> list[KBDocument]:
    docs: list[KBDocument] = []
    story_detections: dict[str, list[tuple[str, list[str]]]] = defaultdict(list)
    for path in sorted((repo / "detections").rglob("*.yml")):
        if "deprecated" in path.parts:
            continue
        d = _load(path)
        if not d or not d.get("name") or str(d.get("status", "")).lower() in {"deprecated", "removed"}:
            continue
        techniques = [str(t) for t in d.get("mitre_attack_id", []) or []]
        stories = [str(s) for s in d.get("analytic_story", []) or []]
        for s in stories:
            story_detections[s].append((str(d["name"]), techniques))
        data_sources = [str(x) for x in d.get("data_source", []) or []]
        search = str(d.get("search", "")).strip()
        rel = path.relative_to(repo).as_posix()
        lines = [f"Splunk detection ({d.get('type', '')}): {d['name']}", one_line(d.get("description"), 800)]
        if techniques:
            lines.append("MITRE ATT&CK: " + ", ".join(techniques))
        if data_sources:
            lines.append("Data sources: " + ", ".join(data_sources[:8]))
        if d.get("known_false_positives"):
            lines.append("Known false positives: " + one_line(d["known_false_positives"], 300))
        if search:
            lines.append("Search: " + one_line(search, 500))
        content = [f"# {d['name']}", "", str(d.get("description", "")).strip(), "",
                   f"**Type** : {d.get('type', '')} — **Domaine** : {d.get('security_domain', '')} — **Statut** : {d.get('status', '')}  ",
                   f"**Sources de données** : {', '.join(data_sources)}  ",
                   f"**Analytic stories** : {', '.join(stories)}", "", "## Recherche (SPL)", "```", search, "```",
                   "", "## Mise en œuvre", str(d.get("how_to_implement", "")).strip(),
                   "", "## Faux positifs connus", str(d.get("known_false_positives", "")).strip()]
        docs.append(KBDocument(
            doc_id=f"splunk:detection:{d.get('id')}", collection="detection_guides", source="Splunk",
            document_type="detection_rule", title=str(d["name"]), text="\n".join(lines), content="\n".join(content),
            content_format="markdown", rule_id=str(d.get("id")), mitre_ids=techniques,
            platforms=_platforms(d),
            tags=[f"story:{s}" for s in stories] + [f"type:{d.get('type', '')}", f"domain:{d.get('security_domain', '')}"],
            version=str(d.get("version", "")), source_url=REPO_URL.format(ref=ref, path=rel),
            updated_at=str(d.get("modification_date") or d.get("date") or ""), license=LICENSE,
            extra={k: v for k, v in {"detection_type": d.get("type"), "data_sources": data_sources,
                                     "analytic_stories": stories, "known_false_positives": d.get("known_false_positives"),
                                     "path": rel, "references": (d.get("references") or [])[:8]}.items() if v},
        ))

    for path in sorted((repo / "stories").rglob("*.yml")):
        s = _load(path)
        if not s or not s.get("name") or str(s.get("status", "")).lower() == "deprecated":
            continue
        dets = story_detections.get(str(s["name"]), [])
        techniques = sorted({t for _, ts in dets for t in ts})
        rel = path.relative_to(repo).as_posix()
        lines = [f"Splunk analytic story: {s['name']}", one_line(s.get("description"), 600), one_line(s.get("narrative"), 900)]
        if techniques:
            lines.append("MITRE ATT&CK: " + ", ".join(techniques[:30]))
        if dets:
            lines.append("Detections: " + "; ".join(n for n, _ in dets[:15]))
        content = [f"# {s['name']}", "", str(s.get("description", "")).strip(), "", "## Récit", str(s.get("narrative", "")).strip(),
                   "", f"**Catégories** : {', '.join(map(str, s.get('category', []) or []))} — **Cas d'usage** : {s.get('usecase', '')}"]
        if dets:
            content += ["", "## Détections associées"] + [f"- {n} ({', '.join(ts)})" for n, ts in dets]
        docs.append(KBDocument(
            doc_id=f"splunk:story:{s.get('id')}", collection="detection_guides", source="Splunk",
            document_type="analytic_story", title=str(s["name"]), text="\n".join(lines), content="\n".join(content),
            content_format="markdown", mitre_ids=techniques, tags=[str(c) for c in s.get("category", []) or []],
            version=str(s.get("version", "")), source_url=REPO_URL.format(ref=ref, path=rel),
            updated_at=str(s.get("modification_date") or s.get("date") or ""), license=LICENSE,
            extra={k: v for k, v in {"detections": [n for n, _ in dets][:80], "usecase": s.get("usecase"),
                                     "references": (s.get("references") or [])[:8], "path": rel}.items() if v},
        ))
    return docs
