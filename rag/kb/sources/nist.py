"""NIST SP 800-61 Rev. 3 (PDF) -> fragments par section, 500 à 800 jetons.

Découpage structurel :
- sections 1 et 2 et résumé : paragraphes regroupés dans leur section ;
- section 3 (profil CSF 2.0) : une entrée du tableau par élément CSF (ex. RS.MI-02, « Incidents
  are eradicated »), avec sa priorité et ses recommandations (R), considérations (C) et notes (N) ;
  les éléments consécutifs d'une même fonction CSF sont regroupés jusqu'à ~800 jetons ;
- glossaire : un fragment ; références, acronymes et historique sont exclus.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from rag.kb.schema import KBDocument
from rag.kb.text import chunk_by_tokens, estimate_tokens

LICENSE = "Domaine public (publication du gouvernement fédéral américain, NIST) — citer NIST SP 800-61r3"
SOURCE_URL = "https://doi.org/10.6028/NIST.SP.800-61r3"
DOC_TITLE = "NIST SP 800-61r3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management"

_HEADER_RE = re.compile(r"^(NIST SP 800-61r3\s+Incident Response Recommendations and|April 2025\s+Considerations for Cyber Risk Management|[ivxlc]+|\d{1,3})\s*$")
_TABLE_HEADER = "CSF Element CSF Element Description Priority Recommendations, Considerations, Notes"
_CSF_ID_RE = re.compile(r"^(?P<id>(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}(?:-\d{2})?|(?:GV|ID|PR|DE|RS|RC) \((?:Govern|Identify|Protect|Detect|Respond|Recover)\))\s")
_MARK_RE = re.compile(r"^(?:[NRC]\d{1,2}:|•|\d+\)|Fig\. \d|Table \d)")
_PRIORITY_RE = re.compile(r"\b(High|Medium|Low)\b")
CSF_FUNCTIONS = {"GV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}
SKIP_SECTIONS = ("References", "Appendix A", "Appendix C")


def _clean_page(text: str) -> list[str]:
    lines = [ln.rstrip() for ln in (text or "").splitlines()]
    out = []
    for i, ln in enumerate(lines):
        s = ln.strip()
        if i < 5 and (not s or _HEADER_RE.match(s)):
            continue
        if s == _TABLE_HEADER:
            continue
        out.append(s)
    return out


def _reflow(lines: list[str]) -> list[str]:
    """Recompose les paragraphes coupés par la mise en page."""
    paras: list[str] = []
    buf = ""
    for ln in lines:
        if not ln:
            if buf:
                paras.append(buf)
                buf = ""
            continue
        starts_new = bool(_CSF_ID_RE.match(ln) or _MARK_RE.match(ln) or re.match(r"^\d+(\.\d+)*\.\s+[A-Z]", ln))
        if buf and starts_new:
            paras.append(buf)
            buf = ln
        elif buf:
            buf = buf + ln if buf.endswith("-") and not buf.endswith(" -") else f"{buf} {ln}"
        else:
            buf = ln
    if buf:
        paras.append(buf)
    return paras


def _outline(reader: Any) -> list[tuple[str, int, int]]:
    entries: list[tuple[str, int, int]] = []

    def walk(items: list[Any], depth: int) -> None:
        for it in items:
            if isinstance(it, list):
                walk(it, depth + 1)
            else:
                entries.append((it.title.strip(), reader.get_destination_page_number(it), depth))

    walk(reader.outline, 0)
    return entries


def build_documents(pdf_path: Path, *, updated_at: str = "2025-04-03") -> list[KBDocument]:
    import pypdf

    reader = pypdf.PdfReader(str(pdf_path))
    pages = [_clean_page(p.extract_text() or "") for p in reader.pages]
    outline = _outline(reader)
    if not outline:
        return []

    # Position (page, ligne) de chaque titre de section
    def norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]", "", s.lower())

    positions: list[tuple[str, int, int, int]] = []
    for title, page, depth in outline:
        target = norm(title)
        found = None
        for p in range(page, min(page + 2, len(pages))):
            for li, ln in enumerate(pages[p]):
                if norm(ln) == target or (len(target) > 12 and norm(ln).startswith(target)):
                    found = (p, li)
                    break
            if found:
                break
        positions.append((title, *(found or (page, 0)), depth))
    positions.sort(key=lambda x: (x[1], x[2]))

    docs: list[KBDocument] = []
    for idx, (title, page, line, depth) in enumerate(positions):
        nxt = positions[idx + 1] if idx + 1 < len(positions) else (None, len(pages), 0, 0)
        # une section parente sans texte propre (ex. « 3. CSF 2.0 Community Profile ») garde son introduction
        if title.startswith(SKIP_SECTIONS):
            continue
        lines: list[str] = []
        for p in range(page, nxt[1] + 1 if nxt[1] < len(pages) else len(pages)):
            start = line + 1 if p == page else 0
            end = nxt[2] if p == nxt[1] else len(pages[p])
            lines.extend(pages[p][start:end])
            lines.append("")
        paras = _reflow(lines)
        if not paras or sum(estimate_tokens(p) for p in paras) < 25:
            continue
        number = title.split(" ")[0].rstrip(".") if re.match(r"^\d", title) else re.sub(r"\W+", "-", title.lower()).strip("-")
        is_profile = number.startswith("3.") and number != "3"
        if is_profile:
            chunks = _profile_chunks(paras)
        else:
            chunks = [{"text": c, "csf": []} for c in chunk_by_tokens(paras, 500, 800)]
        for i, ch in enumerate(chunks):
            csf = ch["csf"]
            functions = sorted({CSF_FUNCTIONS[c[:2]] for c in csf if c[:2] in CSF_FUNCTIONS})
            label = f" ({csf[0]} … {csf[-1]})" if len(csf) > 1 else (f" ({csf[0]})" if csf else "")
            heading = f"NIST SP 800-61r3 — {title}{label}"
            docs.append(KBDocument(
                doc_id=f"nist:sp800-61r3:{number}#{i}", collection="incident_response", source="NIST",
                document_type="guidance", title=heading,
                text=f"{heading}\n{ch['text']}", content=f"## {title}{label}\n\n{ch['text']}", content_format="markdown",
                version="SP 800-61r3 (avril 2025)", source_url=SOURCE_URL, updated_at=updated_at, license=LICENSE,
                parent_id=f"nist:sp800-61r3:{number}", chunk_index=i, tags=functions,
                extra={k: v for k, v in {"section": title, "section_number": number, "page": page + 1,
                                         "csf_elements": csf, "csf_functions": functions,
                                         "priorities": ch.get("priorities"), "tokens": estimate_tokens(ch["text"])}.items() if v},
            ))
    return docs


def _profile_chunks(paras: list[str], max_tokens: int = 800, min_tokens: int = 500) -> list[dict[str, Any]]:
    """Tableau CSF : une unité par élément (identifiant + description + priorité + R/C/N)."""
    entries: list[dict[str, Any]] = []
    intro: list[str] = []
    for p in paras:
        m = _CSF_ID_RE.match(p)
        if m:
            csf_id = m.group("id")
            short = csf_id.split(" ")[0]
            prio = _PRIORITY_RE.search(p[: 260])
            entries.append({"csf": short, "priority": prio.group(1) if prio else None, "paras": [p]})
        elif entries:
            entries[-1]["paras"].append(p)
        else:
            intro.append(p)
    chunks: list[dict[str, Any]] = []
    if intro:
        for c in chunk_by_tokens(intro, min_tokens, max_tokens):
            chunks.append({"text": c, "csf": []})
    buf: list[dict[str, Any]] = []
    size = 0

    def flush() -> None:
        nonlocal buf, size
        if buf:
            chunks.append({"text": "\n\n".join("\n".join(e["paras"]) for e in buf), "csf": [e["csf"] for e in buf],
                           "priorities": {e["csf"]: e["priority"] for e in buf if e["priority"]}})
        buf, size = [], 0

    for e in entries:
        n = sum(estimate_tokens(p) for p in e["paras"])
        same_function = not buf or buf[-1]["csf"][:2] == e["csf"][:2]
        if buf and (size + n > max_tokens or not same_function):
            flush()
        buf.append(e)
        size += n
        if size >= min_tokens:
            flush()
    flush()
    return chunks
