"""MITRE ATT&CK Enterprise (STIX 2.1) -> techniques, groupes, logiciels, campagnes, mitigations,
composants de données.

Une technique ou sous-technique par document : description, tactiques, plateformes, stratégies
de détection et analytiques (ATT&CK v18+), composants de données, mitigations, exemples de
procédures. Les relations (groupe/logiciel/campagne -> technique) sont reprises dans les deux sens.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from rag.attack_loader import clean_text
from rag.kb.schema import KBDocument
from rag.kb.text import truncate_words

LICENSE = ("© The MITRE Corporation. ATT&CK® est reproduit avec l'autorisation de The MITRE Corporation "
           "(conditions d'utilisation : https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)")


def _ext(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def _active(obj: dict[str, Any] | None) -> bool:
    return bool(obj) and not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def parse_bundle(bundle: dict[str, Any], *, max_procedures: int = 8, max_analytics: int = 4) -> tuple[list[KBDocument], dict[str, Any]]:
    objects = bundle.get("objects", [])
    by_id = {o["id"]: o for o in objects}
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objects if o.get("type") == "x-mitre-tactic" and _active(o)}
    collection_version = next((o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None)
    latest = max((o.get("modified", "") for o in objects), default="")[:10]
    version = collection_version or f"enterprise-attack@{latest}"

    uses: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)       # technique -> (acteur, description)
    used_by_actor: dict[str, list[str]] = defaultdict(list)                     # acteur -> techniques
    actor_software: dict[str, list[str]] = defaultdict(list)                    # groupe/campagne -> logiciels
    strategies: dict[str, list[dict[str, Any]]] = defaultdict(list)             # technique -> stratégies
    mitigations: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    mitigated: dict[str, list[str]] = defaultdict(list)
    attributed: dict[str, list[str]] = defaultdict(list)                        # campagne -> groupes

    for rel in objects:
        if rel.get("type") != "relationship" or not _active(rel):
            continue
        src, tgt = by_id.get(rel.get("source_ref")), by_id.get(rel.get("target_ref"))
        if not (_active(src) and _active(tgt)):
            continue
        rtype = rel.get("relationship_type")
        if rtype == "uses" and tgt["type"] == "attack-pattern":
            uses[tgt["id"]].append((src, clean_text(rel.get("description"))))
            used_by_actor[src["id"]].append(tgt["id"])
        elif rtype == "uses" and tgt["type"] in {"malware", "tool"}:
            actor_software[src["id"]].append(tgt["id"])
        elif rtype == "detects" and src["type"] == "x-mitre-detection-strategy":
            strategies[tgt["id"]].append(src)
        elif rtype == "mitigates" and src["type"] == "course-of-action":
            mitigations[tgt["id"]].append((src, clean_text(rel.get("description"))))
            mitigated[src["id"]].append(tgt["id"])
        elif rtype == "attributed-to":
            attributed[src["id"]].append(tgt["id"])

    def tid(stix_id: str) -> str | None:
        return _ext(by_id[stix_id])[0] if stix_id in by_id else None

    def name_of(stix_id: str) -> str:
        o = by_id.get(stix_id) or {}
        return o.get("name", "?")

    # composants de données cités par les analytiques
    dc_names = {o["id"]: o.get("name", "") for o in objects if o.get("type") == "x-mitre-data-component"}
    dc_usage: dict[str, set[str]] = defaultdict(set)

    techniques_index: dict[str, dict[str, Any]] = {}
    docs: list[KBDocument] = []
    technique_objs = [o for o in objects if o.get("type") == "attack-pattern" and _active(o) and _ext(o)[0]]
    sub_by_parent: dict[str, list[str]] = defaultdict(list)
    for o in technique_objs:
        t = _ext(o)[0]
        techniques_index[t] = {"name": o["name"], "tactics": [k["phase_name"] for k in o.get("kill_chain_phases", [])
                                                             if k.get("kill_chain_name") == "mitre-attack"]}
        if "." in t:
            sub_by_parent[t.split(".")[0]].append(t)

    for o in technique_objs:
        t, url = _ext(o)
        info = techniques_index[t]
        parent = t.split(".")[0] if "." in t else None
        title = f"{t} — {o['name']}" if not parent else f"{t} — {techniques_index.get(parent, {}).get('name', '?')}: {o['name']}"
        description = clean_text(o.get("description"))

        analytics: list[dict[str, Any]] = []
        data_components: set[str] = set()
        for strat in strategies.get(o["id"], []):
            for aref in strat.get("x_mitre_analytic_refs", []):
                a = by_id.get(aref)
                if not _active(a):
                    continue
                comps = [dc_names.get(ls.get("x_mitre_data_component_ref"), "") for ls in a.get("x_mitre_log_source_references", [])]
                comps = [c for c in comps if c]
                data_components.update(comps)
                for c in comps:
                    dc_usage[c].add(t)
                analytics.append({"strategy": strat.get("name", ""), "platforms": a.get("x_mitre_platforms", []),
                                  "text": clean_text(a.get("description")), "data_components": comps})
        analytics.sort(key=lambda a: (0 if {"Linux", "Windows"} & set(a["platforms"]) else 1))
        mits = sorted({(m.get("name", ""), _ext(m)[0] or "") for m, _ in mitigations.get(o["id"], [])})
        procs = sorted(uses.get(o["id"], []), key=lambda p: (p[0]["type"] != "intrusion-set", len(p[1])))
        groups = sorted({p[0]["name"] for p in procs if p[0]["type"] == "intrusion-set"})
        software = sorted({p[0]["name"] for p in procs if p[0]["type"] in {"malware", "tool"}})
        tactic_names = [tactics.get(x, x) for x in info["tactics"]]

        lines = [f"MITRE ATT&CK technique {title}", f"Tactics: {', '.join(tactic_names)}",
                 f"Platforms: {', '.join(o.get('x_mitre_platforms', []))}", truncate_words(description, 220)]
        if analytics:
            lines.append("Detection: " + " ".join(truncate_words(a["text"], 45) for a in analytics[:3]))
        if data_components:
            lines.append("Data components: " + ", ".join(sorted(data_components)))
        if mits:
            lines.append("Mitigations: " + ", ".join(m[0] for m in mits[:8]))

        md = [f"# {title}", "", f"**Tactiques** : {', '.join(tactic_names)}  ",
              f"**Plateformes** : {', '.join(o.get('x_mitre_platforms', []))}  ", f"**Référence** : {url}", "", description]
        if sub_by_parent.get(t):
            md += ["", "## Sous-techniques", ", ".join(f"{s} {techniques_index[s]['name']}" for s in sorted(sub_by_parent[t]))]
        if analytics:
            md += ["", "## Détection (stratégies et analytiques ATT&CK)"]
            md += [f"- **{a['strategy']}** ({', '.join(a['platforms'])}) : {a['text']}"
                   + (f" — sources : {', '.join(a['data_components'])}" if a["data_components"] else "")
                   for a in analytics[:max_analytics * 2]]
        if mits:
            md += ["", "## Mitigations"] + [f"- {mid} {mname}" for mname, mid in mits]
        if procs:
            md += ["", "## Exemples de procédures"] + [f"- **{p[0]['name']}** : {p[1]}" for p in procs[:max_procedures] if p[1]]

        docs.append(KBDocument(
            doc_id=f"mitre:technique:{t}", collection="mitre_attack", source="MITRE ATT&CK", document_type="technique",
            title=title, text="\n".join(lines), content="\n".join(md), content_format="markdown", mitre_ids=[t],
            tactics=info["tactics"], platforms=o.get("x_mitre_platforms", []), version=version, source_url=url,
            updated_at=o.get("modified", "")[:10], license=LICENSE,
            extra={k: v for k, v in {
                "technique_id": t, "name": o["name"], "parent": parent, "is_subtechnique": bool(parent),
                "subtechniques": sorted(sub_by_parent.get(t, [])), "data_components": sorted(data_components),
                "mitigations": [f"{mid} {mname}" for mname, mid in mits], "groups": groups[:40], "software": software[:40],
                "detection": [a["text"] for a in analytics[:max_analytics]],
            }.items() if v not in (None, [], False)},
        ))

    def actor_doc(o: dict[str, Any], kind: str, doc_type: str) -> KBDocument | None:
        ext_id, url = _ext(o)
        if not ext_id:
            return None
        techs = sorted({x for x in (tid(s) for s in used_by_actor.get(o["id"], [])) if x})
        softs = sorted({name_of(s) for s in actor_software.get(o["id"], [])})
        desc = clean_text(o.get("description"))
        aliases = [a for a in o.get("aliases", o.get("x_mitre_aliases", [])) if a != o["name"]]
        lines = [f"MITRE ATT&CK {kind} {ext_id} {o['name']}" + (f" (aliases: {', '.join(aliases[:8])})" if aliases else ""),
                 truncate_words(desc, 200)]
        if techs:
            lines.append("Techniques: " + ", ".join(f"{x} {techniques_index[x]['name']}" for x in techs[:25] if x in techniques_index))
        if softs:
            lines.append("Software: " + ", ".join(softs[:20]))
        md = [f"# {ext_id} — {o['name']}", "", f"**Type** : {kind}  ", f"**Référence** : {url}", ""]
        if aliases:
            md.append(f"**Alias** : {', '.join(aliases)}\n")
        md.append(desc)
        if attributed.get(o["id"]):
            md += ["", "**Attribuée à** : " + ", ".join(name_of(g) for g in attributed[o["id"]])]
        if techs:
            md += ["", "## Techniques utilisées"] + [f"- {x} {techniques_index[x]['name']}" for x in techs if x in techniques_index]
        if softs:
            md += ["", "## Logiciels", ", ".join(softs)]
        return KBDocument(
            doc_id=f"mitre:{doc_type}:{ext_id}", collection="mitre_attack", source="MITRE ATT&CK", document_type=doc_type,
            title=f"{ext_id} — {o['name']}", text="\n".join(lines), content="\n".join(md), content_format="markdown",
            mitre_ids=techs, tactics=sorted({ta for x in techs for ta in techniques_index.get(x, {}).get("tactics", [])}),
            platforms=o.get("x_mitre_platforms", []), version=version, source_url=url,
            updated_at=o.get("modified", "")[:10], license=LICENSE,
            extra={k: v for k, v in {"attack_id": ext_id, "aliases": aliases, "software": softs[:60],
                                     "techniques": techs}.items() if v},
        )

    for o in objects:
        if not _active(o):
            continue
        typ = o.get("type")
        doc = None
        if typ == "intrusion-set":
            doc = actor_doc(o, "group", "group")
        elif typ in {"malware", "tool"}:
            doc = actor_doc(o, typ, "software")
        elif typ == "campaign":
            doc = actor_doc(o, "campaign", "campaign")
        elif typ == "course-of-action":
            ext_id, url = _ext(o)
            techs = sorted({x for x in (tid(s) for s in mitigated.get(o["id"], [])) if x})
            if not ext_id or not ext_id.startswith("M"):
                continue
            desc = clean_text(o.get("description"))
            doc = KBDocument(
                doc_id=f"mitre:mitigation:{ext_id}", collection="mitre_attack", source="MITRE ATT&CK",
                document_type="mitigation", title=f"{ext_id} — {o['name']}",
                text=f"MITRE ATT&CK mitigation {ext_id} {o['name']}\n{truncate_words(desc, 200)}\nMitigates: "
                     + ", ".join(f"{x} {techniques_index[x]['name']}" for x in techs[:30] if x in techniques_index),
                content="\n".join([f"# {ext_id} — {o['name']}", "", desc, "", "## Techniques atténuées"]
                                  + [f"- {x} {techniques_index[x]['name']}" for x in techs if x in techniques_index]),
                content_format="markdown", mitre_ids=techs, version=version, source_url=url,
                updated_at=o.get("modified", "")[:10], license=LICENSE, extra={"attack_id": ext_id, "techniques": techs},
            )
        elif typ == "x-mitre-data-component":
            ext_id, url = _ext(o)
            techs = sorted(dc_usage.get(o.get("name", ""), set()))
            desc = clean_text(o.get("description"))
            doc = KBDocument(
                doc_id=f"mitre:data_component:{ext_id or o['id']}", collection="mitre_attack", source="MITRE ATT&CK",
                document_type="data_component", title=f"{ext_id or ''} — {o['name']}".strip(" —"),
                text=f"MITRE ATT&CK data component {o['name']}\n{truncate_words(desc, 150)}\nDetects techniques: "
                     + ", ".join(techs[:40]),
                content="\n".join([f"# {o['name']}", "", desc, "", "## Techniques détectables", ", ".join(techs)]),
                content_format="markdown", mitre_ids=techs, version=version, source_url=url,
                updated_at=o.get("modified", "")[:10], license=LICENSE,
                extra={"attack_id": ext_id, "log_sources": [f"{ls.get('name')}:{ls.get('channel')}" for ls in o.get("x_mitre_log_sources", [])][:20]},
            )
        if doc:
            docs.append(doc)

    meta = {"version": version, "modified": latest, "tactics": tactics, "techniques": techniques_index}
    return docs, meta
