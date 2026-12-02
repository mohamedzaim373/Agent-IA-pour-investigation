"""Exécuteurs des outils de connaissance et de TI structurée, appelés par la passerelle.

Chaque outil renvoie {"items": [...], "meta": {...}} : chaque élément devient une preuve
(EV-xxx) avec sa source, sa référence (doc_id, CVE) et un résumé citable dans le rapport.
"""

from __future__ import annotations

from typing import Any, Callable

from connectors.base import ConnectorError
from gateway.tool_schemas import CveLookupArgs, HostVulnerabilitiesArgs, KnowledgeSearchArgs, WazuhRuleLookupArgs
from rag.kb.engine import KnowledgeBase
from rag.kb.text import one_line

VERSION = "1.0"


def _doc_item(doc: dict[str, Any], *, event_type: str, summary: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    keep = {k: doc.get(k) for k in ("doc_id", "collection", "source", "document_type", "title", "rule_id", "mitre_ids",
                                    "tactics", "severity", "level", "platforms", "version", "source_url", "license")}
    return {"source": f"kb:{(doc.get('source') or 'kb').lower().replace(' ', '_').replace('&', '')}", "event_type": event_type,
            "timestamp": None, "host": None, "summary": summary, "raw_ref": doc.get("doc_id"),
            **{k: v for k, v in keep.items() if v not in (None, [], "")}, **(extra or {})}


class KnowledgeTools:
    VERSION = VERSION

    def __init__(self, kb: KnowledgeBase, vuln_intel: Any = None):
        self.kb = kb
        self.vuln = vuln_intel

    # ------------------------------------------------------------ wazuh_rule_lookup
    def wazuh_rule_lookup(self, args: WazuhRuleLookupArgs) -> dict[str, Any]:
        info = self.kb.wazuh_rule(args.rule_id)
        if info is None:
            return {"items": [], "meta": {"rule_id": args.rule_id, "found": False,
                                          "note": f"règle {args.rule_id} absente de la base (ruleset {self._ruleset_version()})"}}
        rule = info["rule"]
        extra = rule.get("extra") or {}
        corr = (f" ; corrélation : {extra['frequency']} événements en {extra.get('timeframe')} s"
                f"{' (' + ', '.join(extra.get('same', [])) + ')' if extra.get('same') else ''}") if extra.get("frequency") else ""
        conds = "; ".join(f"{c.get('name') or c['type']} « {one_line(c['value'], 80)} »" for c in extra.get("conditions", [])[:4])
        techniques = rule.get("mitre_ids") or []
        summary = (f"Règle Wazuh {rule['rule_id']} (niveau {rule.get('level')}) : {rule['title'].split(' — ', 1)[-1]}"
                   f"{corr}{' ; conditions : ' + conds if conds else ''}"
                   f"{' ; MITRE ' + ', '.join(techniques) if techniques else ''}"
                   f"{' ; parentes : ' + ', '.join(p.get('rule_id', '') for p in info['parents']) if info['parents'] else ''}")
        items = [_doc_item(rule, event_type="kb_wazuh_rule", summary=summary, extra={
            "xml": (rule.get("content") or "")[:3000], "groups": rule.get("tags", []), "frequency": extra.get("frequency"),
            "timeframe": extra.get("timeframe"), "same": extra.get("same", []), "conditions": extra.get("conditions", [])[:10],
            "parents": [p.get("rule_id") for p in info["parents"]], "children": [c.get("rule_id") for c in info["children"]],
            "decoder": (info.get("decoder") or {}).get("extra", {}).get("decoder_name"),
            "compliance": extra.get("compliance", [])[:12]})]
        for p in info["parents"][:3]:
            items.append(_doc_item(p, event_type="kb_wazuh_rule",
                                   summary=f"Règle parente {p.get('rule_id')} (niveau {p.get('level')}) : {p['title'].split(' — ', 1)[-1]}",
                                   extra={"xml": (p.get("content") or "")[:1500], "relation": "parent"}))
        if info.get("decoder"):
            d = info["decoder"]
            fields = (d.get("extra") or {}).get("fields", [])
            items.append(_doc_item(d, event_type="kb_wazuh_decoder",
                                   summary=f"Décodeur {d['extra'].get('decoder_name')} : champs extraits {', '.join(fields[:12]) or '—'}",
                                   extra={"relation": "decoder", "fields": fields[:30]}))
        for t in techniques[:4]:
            if "." not in t and any(x.startswith(t + ".") for x in techniques):
                continue
            tech = self.kb.technique(t)
            if tech:
                te = tech.get("extra") or {}
                items.append(_doc_item(tech, event_type="kb_technique",
                                       summary=f"Technique rattachée par la règle : {tech['title']} ({', '.join(tech.get('tactics', []))})",
                                       extra={"technique_id": te.get("technique_id"), "relation": "rule_mitre",
                                              "detection": te.get("detection", [])[:2], "mitigations": te.get("mitigations", [])[:6]}))
        return {"items": items, "meta": {"rule_id": args.rule_id, "found": True, "ruleset": rule.get("version"),
                                         "index": self.kb.state.get("status")}}

    def _ruleset_version(self) -> str:
        return ((self.kb.stats().get("sources") or {}).get("wazuh") or {}).get("version") or "?"

    # ------------------------------------------------------------ knowledge_search
    def knowledge_search(self, args: KnowledgeSearchArgs) -> dict[str, Any]:
        filters: dict[str, Any] = {}
        if args.mitre_ids:
            filters["mitre_ids"] = args.mitre_ids
        if args.source:
            filters["source"] = args.source
        if args.document_type:
            filters["document_type"] = args.document_type
        if args.rule_id:
            filters["rule_id"] = args.rule_id
        res = self.kb.search(args.query, collections=args.collections or None, filters=filters, limit=args.k,
                             prefer_platform=args.platform)
        if not res.hits and filters.get("mitre_ids"):
            relaxed = {k: v for k, v in filters.items() if k != "mitre_ids"}
            res = self.kb.search(args.query, collections=args.collections or None, filters=relaxed, limit=args.k,
                                 prefer_platform=args.platform)
            res.trace["relaxed_filter"] = "mitre_ids"
        items = []
        for h in res.hits:
            s = KnowledgeBase._evidence(h)
            kind = {"detection_rule": "détection", "sigma_rule": "règle Sigma", "technique": "technique", "procedure": "procédure",
                    "guidance": "méthodologie", "analytic_story": "analytic story"}.get(s.get("document_type"), s.get("document_type"))
            extra = {"score": s["score"], "dense_rank": s.get("dense_rank"), "sparse_rank": s.get("sparse_rank"),
                     "rerank": s.get("rerank"), "snippet": s.get("snippet")}
            for key in ("investigation_steps", "falsepositives", "false_positives", "known_false_positives", "phase",
                        "playbook", "csf_elements", "logsource", "data_sources"):
                if s.get(key):
                    extra[key] = s[key] if not isinstance(s[key], str) else s[key][:1200]
            if s.get("content_format") in {"yaml", "xml"}:
                extra["content"] = (h.doc.get("content") or "")[:2500]
            items.append(_doc_item(h.doc, event_type="kb_document",
                                   summary=f"[{s.get('source')} · {kind}] {s.get('title')} — {one_line(s.get('snippet'), 220)}",
                                   extra=extra))
        meta = {"query": args.query, "returned": len(items), "mode": res.trace.get("mode"), "reranker": res.trace.get("reranker"),
                "dense_encoder": res.trace.get("dense_encoder"), "filters": filters, "elapsed_ms": res.trace.get("elapsed_ms")}
        if res.trace.get("relaxed_filter"):
            meta["note"] = "aucun document pour ces techniques : filtre ATT&CK relâché"
        return {"items": items, "meta": meta}

    # ------------------------------------------------------------ cve_lookup
    def cve_lookup(self, args: CveLookupArgs) -> dict[str, Any]:
        if self.vuln is None:
            raise ConnectorError("renseignement sur les vulnérabilités non configuré")
        r = self.vuln.lookup(args.cve)
        nvd = r.get("nvd") or {}
        item = {"source": "cisa-kev+nvd", "event_type": "vulnerability_intel", "timestamp": None, "host": None,
                "summary": f"{r['summary']} — priorité {r['priority']} ({r['priority_reason']})", "raw_ref": args.cve,
                "cve": args.cve, "in_kev": r["in_kev"], "priority": r["priority"], "priority_reason": r["priority_reason"],
                "kev": r.get("kev"), "cvss": nvd.get("cvss"), "cwe": nvd.get("cwe"), "description": one_line(nvd.get("description"), 600),
                "url": nvd.get("url") or f"https://nvd.nist.gov/vuln/detail/{args.cve}", "sources": r["sources"]}
        return {"items": [item], "meta": {"queried": args.cve, "errors": r.get("errors", {}),
                                          "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD."}}

    # ------------------------------------------------------------ host_vulnerabilities
    def host_vulnerabilities(self, fetch: Callable[[HostVulnerabilitiesArgs], list[dict[str, Any]]]) -> Callable[[HostVulnerabilitiesArgs], dict[str, Any]]:
        def run(args: HostVulnerabilitiesArgs) -> dict[str, Any]:
            vulns = [v for v in fetch(args) if (v.get("score") or 0) >= args.min_score]
            if self.vuln is not None:
                vulns = self.vuln.enrich_vulnerabilities(vulns)
            items = []
            for v in vulns[: args.limit]:
                flags = []
                if v.get("in_kev"):
                    flags.append("KEV" + (" — rançongiciels" if v.get("ransomware") == "Known" else ""))
                items.append({**v, "source": "wazuh-vulnerabilities", "event_type": "vulnerability_state",
                              "summary": f"{v['cve']} sur {v.get('package')} {v.get('version')} ({v.get('severity')}, CVSS {v.get('score')})"
                                         f"{' — ' + ', '.join(flags) if flags else ''} — priorité {v.get('priority', '?')}"})
            kev = sum(1 for v in vulns if v.get("in_kev"))
            return {"items": items, "meta": {"host": args.host, "returned": len(items), "total": len(vulns), "in_kev": kev,
                                             "index": "wazuh-states-vulnerabilities-*",
                                             **({"note": f"aucune vulnérabilité connue pour {args.host}"} if not vulns else {})}}
        return run
