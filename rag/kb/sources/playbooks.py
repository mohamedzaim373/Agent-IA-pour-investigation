"""Procédures de réponse aux incidents (knowledge/playbooks/*.md) -> un fragment par procédure.

Chaque fichier a un en-tête YAML (techniques, tactiques, règles Wazuh liées, éléments CSF NIST)
et des sections `##` (qualification, investigation, preuves, confinement, éradication, faux
positifs, clôture) : chaque section devient un document (découpage par procédure).
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from rag.kb.schema import KBDocument

LICENSE = "Projet (procédures rédigées pour la plateforme, alignées sur NIST SP 800-61r3)"
_FRONT_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
_SECTION_RE = re.compile(r"^## (.+)$", re.MULTILINE)
PHASES = {"scope and triggers": "scope", "triage (first 15 minutes)": "triage", "investigation": "investigation",
          "evidence to collect": "evidence", "containment (requires analyst approval)": "containment",
          "eradication and recovery": "eradication", "false positives": "false_positives", "closure criteria": "closure"}


def build_documents(directory: Path, *, updated_at: str | None = None) -> list[KBDocument]:
    docs: list[KBDocument] = []
    for path in sorted(directory.glob("*.md")):
        raw = path.read_text(encoding="utf-8")
        m = _FRONT_RE.match(raw)
        meta = yaml.safe_load(m.group(1)) if m else {}
        body = raw[m.end():] if m else raw
        pid = meta.get("id", path.stem)
        title = meta.get("title", path.stem)
        sections = list(_SECTION_RE.finditer(body))
        for i, sec in enumerate(sections):
            end = sections[i + 1].start() if i + 1 < len(sections) else len(body)
            name = sec.group(1).strip()
            text = body[sec.end():end].strip()
            phase = PHASES.get(name.lower(), re.sub(r"\W+", "_", name.lower()).strip("_"))
            heading = f"Playbook: {title} — {name}"
            docs.append(KBDocument(
                doc_id=f"playbook:{pid}#{phase}", collection="incident_response", source="Playbook",
                document_type="procedure", title=heading, text=f"{heading}\n{text}",
                content=f"## {name}\n\n{text}", content_format="markdown", mitre_ids=meta.get("mitre_ids", []),
                tactics=meta.get("tactics", []), platforms=meta.get("platforms", []), tags=[phase],
                version="1.0", source_url=f"knowledge/playbooks/{path.name}", updated_at=updated_at, license=LICENSE,
                parent_id=f"playbook:{pid}", chunk_index=i,
                extra={k: v for k, v in {"playbook": pid, "phase": phase, "wazuh_rules": [str(r) for r in meta.get("wazuh_rules", [])],
                                         "nist_csf": meta.get("nist_csf", [])}.items() if v},
            ))
    return docs
