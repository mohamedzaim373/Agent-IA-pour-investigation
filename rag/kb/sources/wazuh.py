"""Règles et décodeurs Wazuh (XML) -> un document par règle, un document par décodeur.

La structure XML est conservée : le contenu de chaque document est le bloc `<rule>` d'origine,
recopié tel quel du fichier, et les éléments structurants (niveau, groupes, if_sid, fréquence,
fenêtre, conditions, MITRE) sont extraits en métadonnées. Le texte indexé reprend la description,
les conditions, les règles parentes et le nom des techniques ATT&CK.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path
from typing import Any

from rag.kb.schema import KBDocument, wazuh_severity

LICENSE = "GPL-2.0 — © Wazuh Inc. (règles), © Trend Micro (OSSEC)"
REPO_URL = "https://github.com/wazuh/wazuh/blob/{ref}/ruleset/{kind}/{file}"

COMPLIANCE_PREFIXES = ("pci_dss_", "gdpr_", "hipaa_", "nist_800_53_", "tsc_", "gpg13_", "cis_", "cmmc_", "iso_27001")
_RULE_BLOCK_RE = re.compile(r"<rule\b[^>]*?\bid=\"(\d+)\"[^>]*>.*?</rule>", re.DOTALL)
_DECODER_BLOCK_RE = re.compile(r"<decoder\b[^>]*?\bname=\"([^\"]+)\"[^>]*>.*?</decoder>", re.DOTALL)
_BARE_AMP_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")
_SID_SPLIT_RE = re.compile(r"[,\s]+")

CONDITION_TAGS = ("decoded_as", "match", "regex", "program_name", "hostname", "srcip", "dstip", "srcport",
                  "dstport", "user", "url", "id", "status", "action", "protocol", "system_name", "location",
                  "extra_data", "data", "category", "list")
SAME_TAGS = ("same_source_ip", "same_srcip", "same_user", "same_id", "same_location", "same_dstip",
             "same_srcport", "same_dstport", "same_protocol", "same_action", "same_url", "same_field",
             "different_url", "different_srcip", "different_field", "not_same_source_ip")


_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_LOOSE_LT_RE = re.compile(r"<(?![A-Za-z_/!?])")


def strip_comments(text: str) -> str:
    return _COMMENT_RE.sub("", text)


def parse_xml_fragment(text: str) -> ET.Element:
    """Le format Wazuh est plus permissif que XML : plusieurs éléments racines, « & » et « \\< »
    non échappés dans les expressions régulières, « -- » dans les commentaires."""
    body = strip_comments(re.sub(r"<\?xml[^>]*\?>", "", text))
    try:
        return ET.fromstring(f"<root>{body}</root>")
    except ET.ParseError:
        body = _BARE_AMP_RE.sub("&amp;", _LOOSE_LT_RE.sub("&lt;", body))
        return ET.fromstring(f"<root>{body}</root>")


def _sids(value: str | None) -> list[str]:
    return [s for s in _SID_SPLIT_RE.split(value or "") if s.isdigit()]


def _split_groups(value: str | None) -> list[str]:
    return [g.strip() for g in (value or "").split(",") if g.strip()]


def _text(el: ET.Element) -> str:
    return re.sub(r"\s+", " ", "".join(el.itertext())).strip()


def parse_rules_file(path: Path, file_text: str | None = None) -> list[dict[str, Any]]:
    text = strip_comments(file_text if file_text is not None else path.read_text(encoding="utf-8", errors="replace"))
    raw_blocks = {m.group(1): m.group(0) for m in _RULE_BLOCK_RE.finditer(text)}
    root = parse_xml_fragment(text)
    variables = {v.get("name"): _text(v) for v in root.iter("var") if v.get("name")}
    rules: list[dict[str, Any]] = []
    containers = [g for g in root if g.tag == "group"] or [root]
    for group_el in containers:
        file_groups = _split_groups(group_el.get("name"))
        for rule in group_el.iter("rule"):
            rid = rule.get("id")
            if not rid:
                continue
            level = int(rule.get("level", "0") or 0) if (rule.get("level") or "0").isdigit() else 0
            r: dict[str, Any] = {
                "id": rid, "level": level, "file": path.name,
                "attributes": {k: v for k, v in rule.attrib.items() if k not in {"id", "level"}},
                "groups": list(file_groups), "description": "", "if_sid": [], "if_matched_sid": [],
                "if_group": [], "if_matched_group": [], "conditions": [], "same": [], "mitre": [],
                "options": [], "info": [], "compliance": [],
            }
            for child in rule:
                tag, val = child.tag, _text(child)
                if tag == "description":
                    r["description"] = val
                elif tag in ("if_sid", "if_matched_sid"):
                    r[tag].extend(_sids(val))
                elif tag in ("if_group", "if_matched_group"):
                    r[tag].extend(_split_groups(val))
                elif tag == "group":
                    for g in _split_groups(val):
                        (r["compliance"] if g.startswith(COMPLIANCE_PREFIXES) else r["groups"]).append(g)
                elif tag == "mitre":
                    r["mitre"].extend(_text(i) for i in child.iter("id") if _text(i))
                elif tag == "field":
                    r["conditions"].append({"type": "field", "name": child.get("name", ""), "value": val,
                                            **({"negate": True} if child.get("negate") == "yes" else {})})
                elif tag in CONDITION_TAGS:
                    cond = {"type": tag, "value": val}
                    if child.get("negate") == "yes":
                        cond["negate"] = True
                    if tag == "list":
                        cond["field"] = child.get("field", "")
                    r["conditions"].append(cond)
                elif tag in SAME_TAGS:
                    r["same"].append(tag if tag != "same_field" else f"same_field:{val}")
                elif tag == "options":
                    r["options"].append(val)
                elif tag == "info":
                    r["info"].append({"type": child.get("type", "text"), "value": val})
            r["groups"] = list(dict.fromkeys(r["groups"]))
            block = raw_blocks.get(rid)
            if block is None:
                block = ET.tostring(rule, encoding="unicode")
            for name, value in variables.items():
                r["conditions"] = [{**c, "value": c["value"].replace(f"${name}", value)} for c in r["conditions"]]
            r["xml"] = block
            rules.append(r)
    return rules


def parse_decoders_file(path: Path) -> list[dict[str, Any]]:
    text = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
    root = parse_xml_fragment(text)
    raw_by_name: dict[str, list[str]] = defaultdict(list)
    for m in _DECODER_BLOCK_RE.finditer(text):
        raw_by_name[m.group(1)].append(m.group(0))
    out: list[dict[str, Any]] = []
    for dec in root.iter("decoder"):
        name = dec.get("name")
        if not name:
            continue
        d: dict[str, Any] = {"name": name, "file": path.name, "parent": None, "program_name": [], "prematch": [],
                             "regex": [], "order": [], "fts": None}
        for child in dec:
            val = _text(child)
            if child.tag == "parent":
                d["parent"] = val
            elif child.tag in ("program_name", "prematch", "regex"):
                d[child.tag].append(val)
            elif child.tag == "order":
                d["order"].extend(o.strip() for o in val.split(",") if o.strip())
            elif child.tag == "fts":
                d["fts"] = val
        out.append(d)
    merged: dict[str, dict[str, Any]] = {}
    for d in out:
        m = merged.setdefault(d["name"], {**d, "program_name": [], "prematch": [], "regex": [], "order": [], "entries": 0})
        m["entries"] += 1
        m["parent"] = m["parent"] or d["parent"]
        for k in ("program_name", "prematch", "regex", "order"):
            m[k].extend(x for x in d[k] if x not in m[k])
    for name, m in merged.items():
        m["xml"] = "\n\n".join(raw_by_name.get(name, []))
    return list(merged.values())


def _describe_condition(c: dict[str, Any]) -> str:
    neg = "not " if c.get("negate") else ""
    if c["type"] == "field":
        return f"field {c['name']} {neg}matches '{c['value']}'"
    if c["type"] == "list":
        return f"{c.get('field', '')} {neg}in list {c['value']}"
    return f"{c['type']} {neg}'{c['value']}'"


def build_documents(rules_dirs: list[tuple[Path, str]], decoders_dir: Path | None, *, ref: str, updated_at: str | None,
                    techniques: dict[str, dict[str, Any]] | None = None, lab_rules: Path | None = None) -> list[KBDocument]:
    """rules_dirs : [(répertoire, version)] ; techniques : {Txxxx: {name, tactics}} pour enrichir le texte."""
    techniques = techniques or {}
    all_rules: list[tuple[dict[str, Any], str, str]] = []
    for directory, version in rules_dirs:
        for path in sorted(directory.glob("*.xml")):
            for r in parse_rules_file(path):
                all_rules.append((r, version, REPO_URL.format(ref=ref, kind="rules", file=path.name)))
    if lab_rules and lab_rules.exists():
        for r in parse_rules_file(lab_rules):
            all_rules.append((r, "lab", f"lab/wazuh/{lab_rules.name}"))

    by_id = {r["id"]: r for r, _, _ in all_rules}  # en cas de doublon (overwrite), la dernière définition gagne
    children: dict[str, list[str]] = defaultdict(list)
    for r in by_id.values():
        for parent in r["if_sid"] + r["if_matched_sid"]:
            children[parent].append(r["id"])

    docs: list[KBDocument] = []
    seen: set[str] = set()
    for r, version, url in reversed(all_rules):
        if r["id"] in seen:
            continue
        seen.add(r["id"])
        parents = [p for p in dict.fromkeys(r["if_sid"] + r["if_matched_sid"]) if p in by_id]
        tech_names = [f"{t} {techniques[t]['name']}" for t in r["mitre"] if t in techniques]
        tactics = sorted({ta for t in r["mitre"] for ta in techniques.get(t, {}).get("tactics", [])})
        attrs = r["attributes"]
        lines = [f"Wazuh rule {r['id']} (level {r['level']}): {r['description']}"]
        if r["groups"]:
            lines.append("Groups: " + ", ".join(r["groups"]))
        if parents:
            lines.append("Parent rules: " + "; ".join(f"{p} {by_id[p]['description']}" for p in parents[:6]))
        if r["if_group"] or r["if_matched_group"]:
            lines.append("Requires group: " + ", ".join(r["if_group"] + r["if_matched_group"]))
        if r["conditions"]:
            lines.append("Conditions: " + "; ".join(_describe_condition(c) for c in r["conditions"][:12]))
        if "frequency" in attrs:
            lines.append(f"Correlation: {attrs['frequency']} matching events within {attrs.get('timeframe', '?')} s"
                         + (f" ({', '.join(r['same'])})" if r["same"] else ""))
        if r["mitre"]:
            lines.append("MITRE ATT&CK: " + ", ".join(tech_names or r["mitre"]))
        if tactics:
            lines.append("Tactics: " + ", ".join(tactics))
        kids = children.get(r["id"], [])
        if kids:
            lines.append("Child rules: " + "; ".join(f"{k} {by_id[k]['description']}" for k in kids[:5]))
        docs.append(KBDocument(
            doc_id=f"wazuh:rule:{r['id']}", collection="wazuh_rules", source="Wazuh",
            document_type="detection_rule", title=f"{r['id']} — {r['description']}", text="\n".join(lines),
            content=r["xml"], content_format="xml", rule_id=r["id"], mitre_ids=r["mitre"], tactics=tactics,
            severity=wazuh_severity(r["level"]), level=r["level"], tags=r["groups"], version=version,
            source_url=url, updated_at=updated_at, license=LICENSE if version != "lab" else "Projet (règles du laboratoire)",
            extra={k: v for k, v in {
                "file": r["file"], "if_sid": r["if_sid"], "if_matched_sid": r["if_matched_sid"],
                "if_group": r["if_group"], "if_matched_group": r["if_matched_group"],
                "frequency": int(attrs["frequency"]) if attrs.get("frequency", "").isdigit() else None,
                "timeframe": int(attrs["timeframe"]) if attrs.get("timeframe", "").isdigit() else None,
                "same": r["same"], "conditions": r["conditions"], "options": r["options"], "noalert": attrs.get("noalert") == "1",
                "compliance": r["compliance"], "children": kids[:30], "info": r["info"],
                "decoded_as": next((c["value"] for c in r["conditions"] if c["type"] == "decoded_as"), None),
            }.items() if v not in (None, [], False)},
        ))
    docs.reverse()

    if decoders_dir and decoders_dir.exists():
        decoders: dict[str, dict[str, Any]] = {}
        for path in sorted(decoders_dir.glob("*.xml")):
            for d in parse_decoders_file(path):
                decoders.setdefault(d["name"], d)
        users: dict[str, list[str]] = defaultdict(list)
        for r in by_id.values():
            for c in r["conditions"]:
                if c["type"] == "decoded_as":
                    users[c["value"]].append(r["id"])
        for name, d in sorted(decoders.items()):
            lines = [f"Wazuh decoder {name}" + (f" (child of {d['parent']})" if d["parent"] else "")]
            if d["program_name"]:
                lines.append("Program name: " + ", ".join(d["program_name"][:5]))
            if d["prematch"]:
                lines.append("Prematch: " + " | ".join(d["prematch"][:5]))
            if d["order"]:
                lines.append("Extracted fields: " + ", ".join(d["order"][:30]))
            if users.get(name):
                lines.append("Used by rules: " + ", ".join(users[name][:15]))
            docs.append(KBDocument(
                doc_id=f"wazuh:decoder:{name}", collection="wazuh_rules", source="Wazuh", document_type="decoder",
                title=f"Décodeur {name}", text="\n".join(lines), content=d["xml"], content_format="xml",
                version=rules_dirs[0][1] if rules_dirs else None,
                source_url=REPO_URL.format(ref=ref, kind="decoders", file=d["file"]), updated_at=updated_at,
                license=LICENSE,
                extra={k: v for k, v in {"decoder_name": name, "parent": d["parent"], "file": d["file"],
                                         "fields": d["order"], "rules": users.get(name, [])[:50],
                                         "entries": d["entries"]}.items() if v},
            ))
    return docs
