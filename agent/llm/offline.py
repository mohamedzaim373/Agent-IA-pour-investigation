"""OfflineLLM : modèle de référence à base de règles (baseline).

Il implémente les mêmes tâches que les LLM (qualifier, planifier, agir,
rédiger le rapport) à partir du contexte structuré, sans réseau ni GPU. Il
sert à trois choses :
  - faire tourner le prototype et les tests sans clé d'API ;
  - fournir une référence d'évaluation face aux LLM (chapitre 14) ;
  - garantir un comportement déterministe et reproductible.

Ses heuristiques sont volontairement simples et documentées : elles ne
remplacent pas le raisonnement d'un LLM, elles le rendent comparable.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any

from agent.llm.base import BaseLLM
from connectors.base import parse_iso
from gateway.hashing import canonical_json
from gateway.observables import is_internal_ip

# ----------------------------------------------------------------------------
# Indices de comportement suspect : (nom, motif, requête ATT&CK, force)
# ----------------------------------------------------------------------------
COMMAND_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    (name, re.compile(rx, re.IGNORECASE), query, strength)
    for name, rx, query, strength in [
        ("powershell_encoded", r"powershell(\.exe)?\b.*\s-(e|en|enc|enco|encod\w*)\s+[A-Za-z0-9+/=]{16,}",
         "PowerShell execution with encoded command", "medium"),
        ("download_cradle", r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer|bitsadmin\s+/transfer)",
         "download payload from internet ingress tool transfer", "strong"),
        ("certutil_download", r"certutil(\.exe)?\b.*(urlcache|-split|\s-f\s+https?://)",
         "certutil urlcache download ingress tool transfer", "strong"),
        ("lsass_dump", r"(comsvcs(\.dll)?\W+.*minidump|procdump(64)?(\.exe)?\b.*lsass|sekurlsa|mimikatz)",
         "lsass memory dump credential dumping", "strong"),
        ("run_key", r"(reg(\.exe)?\s+add\b.*\\currentversion\\run|new-itemproperty\b.*\\currentversion\\run)",
         "registry run keys persistence", "strong"),
        ("scheduled_task", r"schtasks(\.exe)?\s+/create", "scheduled task creation persistence", "strong"),
        ("whoami", r"\bwhoami(\.exe)?\b", "system owner user discovery whoami", "weak"),
        ("net_user", r"\bnet1?(\.exe)?\s+(user|localgroup)\b", "local account discovery net user", "weak"),
        ("ipconfig", r"\bipconfig(\.exe)?\b", "system network configuration discovery ipconfig", "weak"),
        ("systeminfo", r"\bsysteminfo(\.exe)?\b", "system information discovery systeminfo", "weak"),
        # Linux (auditd, sudo)
        ("linux_download_tmp", r"\b(wget|curl)\b.*\s/(tmp|dev/shm|var/tmp)/",
         "ingress tool transfer download file with wget curl to tmp", "strong"),
        ("linux_tmp_exec", r"((^|\s)(/usr)?(/bin/)?(ba|da|z)?sh\s+/(tmp|dev/shm|var/tmp)/|chmod\s+\+?[0-7]*x\s+/(tmp|dev/shm|var/tmp)/)",
         "command and scripting interpreter unix shell bash script", "strong"),
        ("crontab_persistence", r"(^|/|\s)crontab\s+(?!-l\b)\S+", "scheduled task job cron persistence", "strong"),
        ("pkexec_privesc", r"(^|/|\s)pkexec(\s|$)", "exploitation for privilege escalation pkexec polkit", "strong"),
        ("linux_discovery", r"^(/usr)?(/bin/)?(id|uname(\s+-a)?|whoami|hostname)$", "system information discovery uname id", "weak"),
    ]
]
BRUTE_FORCE_MIN = 5
# Sources de TI par type d'observable (abuse.ch : URLhaus, ThreatFox, MalwareBazaar ; clé Auth-Key requise)
TI_PROVIDERS = {"ip": ["virustotal", "abuseipdb", "threatfox"], "domain": ["virustotal", "urlhaus", "threatfox"],
                "url": ["virustotal", "urlhaus", "threatfox"], "sha256": ["virustotal", "malwarebazaar", "threatfox"],
                "sha1": ["virustotal", "malwarebazaar"], "md5": ["virustotal", "malwarebazaar", "threatfox"]}


def _platform(alert: dict[str, Any]) -> str | None:
    f = alert.get("fields") or {}
    if f.get("event_id") or "\\" in str(f.get("image") or ""):
        return "Windows"
    if f.get("auid") or f.get("message") or alert.get("event_type") in {"logon_failed", "session_opened", "privilege_command"}:
        return "Linux"
    return None

LSASS_ACCESS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff", "0x40"}
SUSPICIOUS_DIRS = re.compile(r"\\(temp|tmp|users\\public|appdata\\local\\temp|programdata|downloads)\\", re.IGNORECASE)
LOLBINS = re.compile(r"\\(powershell|pwsh|cmd|rundll32|regsvr32|mshta|certutil|bitsadmin|wscript|cscript)\.exe$",
                     re.IGNORECASE)
# Agents d'administration reconnus : leurs scripts encodés sont une source
# classique de faux positifs.
HOST_RE = re.compile(r"\b([A-Z][A-Z0-9]{1,14}-[A-Z0-9-]{1,14})\b")
SYSTEM_DIRS = re.compile(r"^[a-z]:\\(windows|program files( \(x86\))?)\\", re.IGNORECASE)
MANAGEMENT_PARENTS = re.compile(r"\\(ccmexec|intunemanagementextension|monitoringhost)\.exe$", re.IGNORECASE)

VERDICT_RANK = {"malicious": 3, "suspicious": 2, "known": 1, "benign": 0, "unknown": -1}


def _basename(path: str | None) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1]


def classify_event(ev: dict[str, Any]) -> dict[str, Any] | None:
    """Indices portés par un événement : {rule, query, strength, legit} ou None."""
    ex = ev.get("excerpt") or ev
    f = ex.get("fields") or {}
    etype = ex.get("event_type") or ev.get("event_type")
    cmd = str(f.get("command_line") or "")
    parent = str(f.get("parent_image") or "")
    legit = bool(MANAGEMENT_PARENTS.search(parent))

    if etype == "process_creation" and cmd:
        for name, rx, query, strength in COMMAND_RULES:
            if rx.search(cmd):
                return {"rule": name, "query": f"{query}: {cmd[:160]}", "strength": strength, "legit": legit}
    if etype == "privilege_command" and cmd:
        for name, rx, query, strength in COMMAND_RULES:
            if rx.search(cmd):
                return {"rule": name, "query": f"{query}: {cmd[:160]}", "strength": strength, "legit": legit}
    if etype == "logon_failed":
        return {"rule": "auth_failure", "query": "brute force password guessing ssh authentication failures",
                "strength": "weak", "legit": False}
    if etype == "logon" and f.get("source_ip") and not is_internal_ip(str(f.get("source_ip"))) and not f.get("logon_type"):
        return {"rule": "external_logon", "query": "valid accounts login with compromised credentials ssh",
                "strength": "medium", "legit": False}
    if etype == "process_access" and _basename(f.get("target_image")).lower() == "lsass.exe":
        access = str(f.get("granted_access") or "").lower()
        if access in LSASS_ACCESS:
            return {"rule": "lsass_access", "query": "process access to lsass memory credential dumping",
                    "strength": "strong", "legit": False}
    if etype == "registry_value_set" and re.search(r"\\currentversion\\run", str(f.get("target_object")), re.I):
        return {"rule": "run_key_value", "query": "registry run keys startup persistence", "strength": "strong",
                "legit": legit}
    if etype == "scheduled_task_created":
        return {"rule": "task_created", "query": "scheduled task created persistence", "strength": "strong",
                "legit": legit}
    if etype == "network_connection":
        dst = str(f.get("destination_ip") or "")
        if dst and not is_internal_ip(dst) and LOLBINS.search(str(f.get("image") or "")):
            return {"rule": "lolbin_external_connection",
                    "query": f"application layer protocol web command and control from {_basename(f.get('image'))}",
                    "strength": "medium", "legit": legit}
    if etype == "file_create":
        target = str(f.get("target_filename") or "")
        if target.lower().endswith(".dmp") and (SUSPICIOUS_DIRS.search(target) or "lsass" in target.lower()):
            return {"rule": "memory_dump_file", "query": "lsass memory dump file written to disk credential dumping",
                    "strength": "strong", "legit": legit}
        if SUSPICIOUS_DIRS.search(target) and target.lower().endswith((".exe", ".dll", ".ps1", ".bat", ".hta")):
            return {"rule": "payload_dropped", "query": "ingress tool transfer payload written to disk",
                    "strength": "medium", "legit": legit}
    return None


def _sig(tool: str, args: dict[str, Any]) -> str:
    key = dict(args)
    key.pop("limit", None)
    return f"{tool}:{canonical_json(key)}"


def _iso(dt) -> str:
    return dt.isoformat().replace("+00:00", "Z")


class OfflineLLM(BaseLLM):
    provider = "offline"
    model = "rules-baseline-1.0"

    def generate(self, task: str, system: str, user: str, context: dict[str, Any] | None = None) -> dict[str, Any]:
        ctx = context or {}
        handler = getattr(self, f"_task_{task}", None)
        if handler is None:
            raise ValueError(f"tâche inconnue : {task}")
        result = handler(ctx)
        # Estimation grossière pour les métriques d'efficience (aucun coût réel).
        self._count(len(user) // 4, len(json.dumps(result, ensure_ascii=False, default=str)) // 4)
        return result

    # ------------------------------------------------------------- qualifier
    def _task_qualify(self, ctx: dict[str, Any]) -> dict[str, Any]:
        alert = ctx.get("alert", {})
        level = int((alert.get("rule") or {}).get("level") or 0)
        severity = "critical" if level >= 13 else "high" if level >= 10 else "medium" if level >= 6 else "low"
        desc = (alert.get("rule") or {}).get("description") or alert.get("summary", "")
        hint = classify_event({"excerpt": alert})
        hypotheses = [
            {"id": "H1", "statement": f"Activité malveillante réelle sur {alert.get('host')} : {desc}",
             "confidence": 0.5},
            {"id": "H2", "statement": "Activité légitime (administration, outil de gestion) déclenchant la règle",
             "confidence": 0.5},
        ]
        if hint and hint["legit"]:
            hypotheses[0]["confidence"], hypotheses[1]["confidence"] = 0.35, 0.65
        return {
            "severity": severity,
            "assessment": f"Alerte de niveau {level} ({desc}). Les observables sont à vérifier dans les journaux, "
                          f"MISP et la Threat Intelligence avant de conclure.",
            "hypotheses": hypotheses,
        }

    # ------------------------------------------------------------- planifier
    def _task_plan(self, ctx: dict[str, Any]) -> dict[str, Any]:
        tools = set(ctx.get("available_tools", []))
        existing = ctx.get("steps", [])
        done_sigs = {_sig(s["tool"], s.get("args", {})) for s in existing}
        pending = [s for s in existing if s.get("status") == "pending"]
        new_steps: list[dict[str, Any]] = []
        changes: list[dict[str, str]] = []
        counter = len(existing)
        max_new = int(ctx.get("max_new_steps", 8))

        def add(tool: str, args: dict[str, Any], objective: str, justification: str,
                related: list[str] | None = None, hyps: list[str] | None = None) -> None:
            nonlocal counter
            if tool not in tools or len(new_steps) >= max_new:
                return
            sig = _sig(tool, args)
            if sig in done_sigs:
                return
            done_sigs.add(sig)
            counter += 1
            new_steps.append({"id": f"S{counter}", "objective": objective, "tool": tool, "args": args,
                              "hypothesis_ids": hyps or ["H1", "H2"], "related_evidence": related or []})
            changes.append({"change": f"ajout de S{counter} ({tool})", "justification": justification})

        alert = ctx.get("alert", {})
        host = alert.get("host")
        t0 = parse_iso(ctx.get("alert_time") or alert.get("timestamp"))
        f = alert.get("fields") or {}

        for d in ctx.get("directives", []):
            if d.get("type") != "impose_lead":
                continue
            text = str(d.get("text", ""))
            if d.get("tool") in tools:
                add(d["tool"], d.get("args", {}), f"Piste imposée par l'analyste : {text}",
                    "consigne de l'analyste (EF-20)")
                continue
            # Piste en texte libre : observables et hôtes cités par l'analyste.
            from agent.entities import extract_observables

            why = f"piste imposée par l'analyste (EF-20) : {text[:120]}"
            for o in extract_observables({"fields": {"description": text}}):
                if o["type"] in {"ip", "domain", "url", "sha256", "sha1", "md5"}:
                    if t0 is not None:
                        add("search_logs", {"ioc": o["value"], "start": _iso(t0 - timedelta(hours=12)),
                                            "end": _iso(t0 + timedelta(hours=12)), "index": "wazuh-archives-*",
                                            "limit": 200}, f"Rechercher {o['value']} dans les journaux", why)
                    add("misp_lookup", {"value": o["value"], "type": o["type"]}, f"Vérifier {o['value']} dans MISP", why)
                    if not o.get("internal"):
                        add("ti_lookup", {"value": o["value"], "type": o["type"]}, f"Réputation de {o['value']}", why)
            for host in sorted(set(HOST_RE.findall(text))):
                if t0 is not None:
                    add("search_logs", {"host": host, "start": _iso(t0 - timedelta(minutes=60)),
                                        "end": _iso(t0 + timedelta(minutes=60)), "index": "wazuh-archives-*",
                                        "limit": 200}, f"Activité de l'hôte {host} autour de l'alerte", why)

        rule = alert.get("rule") or {}
        mitre = [t for t in (rule.get("mitre") or []) if re.fullmatch(r"T\d{4}(\.\d{3})?", str(t))]
        desc = str(rule.get("description") or alert.get("summary") or "")[:300]
        if ctx.get("mode") == "initial":
            if rule.get("id") and str(rule["id"]).isdigit():
                add("wazuh_rule_lookup", {"rule_id": str(rule["id"])},
                    f"Lire la règle Wazuh {rule['id']} : conditions, fréquence, règles parentes, MITRE",
                    "comprendre ce que la règle détecte avant d'interpréter l'alerte (récupération exacte)")
            if desc:
                cmd = str(f.get("command_line") or "")[:200]
                platform = _platform(alert)
                add("knowledge_search", {"query": f"{desc} {cmd}".strip(), "collections": ["sigma_rules", "detection_guides"],
                                         "mitre_ids": mitre[:4], "k": 4, **({"platform": platform} if platform else {})},
                    "Retrouver les détections équivalentes (Sigma, Elastic, Splunk) et leurs faux positifs connus",
                    "comparer la logique de détection Wazuh à d'autres règles (recherche hybride filtrée par technique)")
                add("knowledge_search", {"query": f"{desc} investigation triage containment", "collections": ["incident_response"],
                                         "mitre_ids": mitre[:4], "k": 4},
                    "Retrouver la procédure de réponse et les recommandations NIST applicables",
                    "méthodologie d'investigation et actions de réponse proposées à l'analyste")
            if t0 is not None and (host or f.get("source_ip")):
                cargs: dict[str, Any] = {"around": _iso(t0), "window_minutes": 120}
                if host:
                    cargs["host"] = host
                if f.get("source_ip") and not is_internal_ip(str(f["source_ip"])):
                    cargs["src_ip"] = str(f["source_ip"])
                add("correlate_alerts", cargs, "Corréler les alertes du même hôte, de la même IP ou du même compte",
                    "une alerte isolée ne raconte pas la séquence : force brute, connexion, exécution", hyps=["H1"])
            exploit = {"T1068", "T1190", "T1203", "T1210", "T1110", "T1078", "T1133"}
            cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", json.dumps(alert, default=str), re.IGNORECASE)))
            if host and ({t.split(".")[0] for t in mitre} & exploit or cves):
                add("host_vulnerabilities", {"host": host, "limit": 50},
                    f"Vulnérabilités connues de {host} (priorisées avec CISA KEV)",
                    "une vulnérabilité exploitable change la gravité et oriente la recherche d'exploitation")
            for cve in cves[:3]:
                add("cve_lookup", {"cve": cve.upper()}, f"Fiche {cve.upper()} (KEV, CVSS)", "CVE citée par l'alerte")

        # Vulnérabilités exploitées activement (KEV) : fiche détaillée
        for ev in ctx.get("evidence", []):
            if ev.get("tool") == "host_vulnerabilities" and (ev.get("excerpt") or {}).get("in_kev"):
                cve = (ev.get("excerpt") or {}).get("cve")
                if cve and sum(1 for st in new_steps if st["tool"] == "cve_lookup") < 2:
                    add("cve_lookup", {"cve": cve}, f"Fiche {cve} (exploitation avérée, échéance CISA)",
                        "vulnérabilité de l'hôte présente dans le catalogue KEV", related=[ev["evidence_id"]])

        if ctx.get("mode") == "initial" and t0 is not None:
            add("search_logs", {"host": host, "start": _iso(t0 - timedelta(minutes=60)),
                                "end": _iso(t0 + timedelta(minutes=60)), "index": "wazuh-archives-*", "limit": 200},
                "Reconstituer l'activité de l'hôte une heure avant et après l'alerte",
                "contexte temporel indispensable à la chronologie")
            if f.get("process_guid") or f.get("image"):
                args: dict[str, Any] = {"host": host, "around": _iso(t0), "window_minutes": 60}
                if f.get("process_guid"):
                    args["process_guid"] = f["process_guid"]
                else:
                    args["image"] = f["image"]
                add("get_process_tree", args, "Identifier le processus parent et les processus enfants",
                    "la lignée du processus distingue un usage légitime d'une exécution malveillante")

        # Observables externes à vérifier : réseau d'abord, puis empreintes de
        # fichiers hors des répertoires système (les binaires Windows signés
        # n'apportent rien et consomment le quota de TI).
        candidates = {}
        for o in ctx.get("observables", []) + ctx.get("new_observables", []):
            if o.get("internal") or o["type"] not in {"ip", "domain", "url", "sha256", "sha1", "md5"}:
                continue
            if o["type"] in {"sha256", "sha1", "md5"} and SYSTEM_DIRS.search(str(o.get("context") or "")):
                continue
            candidates.setdefault(f"{o['type']}:{o['value'].lower()}", o)
        priority = {"ip": 0, "domain": 1, "url": 2, "sha256": 3, "sha1": 4, "md5": 5}
        for o in sorted(candidates.values(), key=lambda o: priority[o["type"]]):
            add("misp_lookup", {"value": o["value"], "type": o["type"]},
                f"Vérifier {o['value']} dans la base d'IOC MISP", "observable externe non encore vérifié")
            providers = TI_PROVIDERS.get(o["type"], ["virustotal"])
            add("ti_lookup", {"value": o["value"], "type": o["type"], "providers": providers},
                f"Réputation de {o['value']} ({', '.join(providers)})", "observable externe non encore vérifié")

        mapped = {e for s in existing if s["tool"] == "attack_search" for e in s.get("related_evidence", [])}
        groups: dict[str, list[dict[str, Any]]] = {}
        for ev in ctx.get("evidence", []):
            if ev.get("tool") not in {"search_logs", "get_process_tree"}:
                continue
            groups.setdefault(ev.get("raw_ref") or ev["evidence_id"], []).append(ev)
        for evs in groups.values():
            ids = [e["evidence_id"] for e in evs]
            if any(i in mapped for i in ids):
                continue
            hint = classify_event(evs[0])
            if not hint or hint["legit"]:
                continue
            add("attack_search", {"query": hint["query"], "k": 5},
                f"Rattacher à ATT&CK : {evs[0].get('summary', '')[:90]}",
                f"comportement suspect ({hint['rule']}) non encore rattaché", related=ids, hyps=["H1"])

        if t0 is not None:
            for ioc in ctx.get("malicious_iocs", []):
                add("search_logs", {"ioc": ioc, "start": _iso(t0 - timedelta(hours=12)),
                                    "end": _iso(t0 + timedelta(hours=12)), "index": "wazuh-archives-*", "limit": 200},
                    f"Pivot : rechercher {ioc} sur tous les hôtes", "IOC malveillant confirmé (EF-11)", hyps=["H1"])

        steps = pending + new_steps
        rationale = ("Plan initial : contexte de l'hôte, lignée du processus, vérification des observables."
                     if ctx.get("mode") == "initial" else
                     f"Révision : {len(new_steps)} étape(s) ajoutée(s) à partir des observations.")
        return {"rationale": rationale, "changes": changes, "hypotheses": ctx.get("hypotheses", []), "steps": steps}

    # ------------------------------------------------------------------ agir
    def _task_act(self, ctx: dict[str, Any]) -> dict[str, Any]:
        for step in ctx.get("steps", []):
            if step.get("status") == "pending":
                return {"action": "call_tool", "step_id": step["id"], "tool": step["tool"], "args": step.get("args", {}),
                        "justification": step.get("objective", "")}
        return {"action": "conclude", "reason": "plan exécuté : toutes les vérifications prévues sont faites"}

    # ---------------------------------------------------------------- rapport
    def _task_report(self, ctx: dict[str, Any]) -> dict[str, Any]:
        alert = ctx.get("alert", {})
        host = alert.get("host")
        evidence = ctx.get("evidence", [])
        attack = ctx.get("attack", [])

        # IOC : agrégation des verdicts MISP et TI.
        iocs: dict[str, dict[str, Any]] = {}
        for ev in evidence:
            if ev.get("tool") not in {"misp_lookup", "ti_lookup"}:
                continue
            ex = ev.get("excerpt", {})
            value = ex.get("queried") or ex.get("value")
            if not value:
                continue
            otype = (ev.get("query") or {}).get("type", ex.get("type", "?"))
            cur = iocs.setdefault(value.lower(), {"type": otype, "value": value, "verdict": "unknown",
                                                  "sources": [], "evidence_ids": []})
            verdict = ex.get("verdict", "unknown")
            if verdict == "known":
                verdict = "suspicious"
            if VERDICT_RANK.get(verdict, -1) > VERDICT_RANK.get(cur["verdict"], -1):
                cur["verdict"] = verdict
            if ex.get("source") not in cur["sources"]:
                cur["sources"].append(ex.get("source"))
            cur["evidence_ids"].append(ev["evidence_id"])
        malicious_iocs = [i for i in iocs.values() if i["verdict"] == "malicious"]

        # Événements : regroupement par événement d'origine, puis classification.
        groups: dict[str, list[dict[str, Any]]] = {}
        for ev in evidence:
            if ev.get("tool") in {"search_logs", "get_process_tree"}:
                groups.setdefault(ev.get("raw_ref") or ev["evidence_id"], []).append(ev)
        ev_by_id = {e["evidence_id"]: e for e in evidence}
        tech_by_ev: dict[str, list[str]] = {}
        techniques: dict[str, dict[str, Any]] = {}
        for a in attack:
            related_hints = [classify_event(ev_by_id[i]) for i in a.get("related_evidence", []) if i in ev_by_id]
            strength = "strong" if any(h and h["strength"] == "strong" for h in related_hints) else "medium"
            if not a.get("results"):
                continue
            # Meilleur résultat, plus le second s'il est presque aussi pertinent (sa technique parente, ou une
            # technique d'une autre famille ; pas une sous-technique sœur, ex. cron T1053.003 et at T1053.002).
            first = a["results"][0]["technique_id"]
            tops = a["results"][:1] + [r for r in a["results"][1:2] if float(r.get("score") or 0) >= 0.9
                                       and not ("." in first and "." in r["technique_id"]
                                                and r["technique_id"].split(".")[0] == first.split(".")[0])]
            for top in tops:
                for ev_id in a.get("related_evidence", []):
                    tech_by_ev.setdefault(ev_id, []).append(top["technique_id"])
                t = techniques.setdefault(top["technique_id"], {
                    "technique_id": top["technique_id"], "name": top.get("name", ""), "tactics": top.get("tactics", []),
                    "justification": "", "confidence": 0.0, "evidence_ids": [], "fragment_ids": []})
                t["evidence_ids"] += [e for e in a.get("related_evidence", []) + [top["evidence_id"]]
                                      if e not in t["evidence_ids"]]
                if top["fragment_id"] not in t["fragment_ids"]:
                    t["fragment_ids"].append(top["fragment_id"])
                t["_hints"] = t.get("_hints", []) + [strength]
                t["_queries"] = t.get("_queries", []) + [a.get("query", "")]

        suspicious, legit, strong, timeline, network_evs = [], [], [], [], []
        injected = []
        mal_values = {i["value"].lower() for i in malicious_iocs}
        for ref, evs in groups.items():
            ids = [e["evidence_id"] for e in evs]
            head = evs[0]
            if any("injection_suspected" in (e.get("flags") or []) for e in evs):
                injected.append(ids[0])
            hint = classify_event(head)
            hits = _ioc_hits(head, mal_values)
            if hits and (hint is None or hint["legit"]):
                # Corrélation : l'événement porte un IOC confirmé malveillant (empreinte, destination).
                hint = {"rule": "ioc_match", "query": "", "strength": "strong", "legit": False}
            if hits:
                head = dict(head, summary=f"{head.get('summary', '')} — IOC malveillant : {', '.join(hits)}")
            is_alert = bool((head.get("excerpt") or {}).get("rule"))
            if hint is None and not is_alert:
                continue
            if hint and hint["legit"]:
                legit.append(ids)
                desc = head.get("summary", "") + " — lancé par un agent d'administration reconnu"
                timeline.append({"timestamp": head.get("observed_at"), "host": head.get("host"), "description": desc,
                                 "kind": "observed", "confidence": 0.9, "evidence_ids": ids, "techniques": []})
                continue
            if hint:
                suspicious.append(ids)
                if hint["strength"] == "strong":
                    strong.append(ids)
                if head.get("event_type") == "network_connection":
                    network_evs.append(head)
            techs = sorted({t for i in ids for t in tech_by_ev.get(i, [])})
            timeline.append({"timestamp": head.get("observed_at"), "host": head.get("host"),
                             "description": head.get("summary", ""), "kind": "observed",
                             "confidence": 0.9 if hint else 0.8, "evidence_ids": ids, "techniques": techs})

        # Force brute : échecs d'authentification regroupés par IP source (un échec isolé n'est pas suspect).
        failures_by_ip: dict[str, list[dict[str, Any]]] = {}
        for evs in groups.values():
            head = evs[0]
            f = (head.get("excerpt") or {}).get("fields") or {}
            if head.get("event_type") == "logon_failed" and not (head.get("excerpt") or {}).get("rule"):
                failures_by_ip.setdefault(str(f.get("source_ip") or "?"), []).append(head)
        brute_ips = {ip: evs for ip, evs in failures_by_ip.items() if len(evs) >= BRUTE_FORCE_MIN}
        for ip, evs in brute_ips.items():
            ids = [e["evidence_id"] for e in evs]
            targeted = sorted({str(((e.get("excerpt") or {}).get("fields") or {}).get("user")
                                   or ((e.get("excerpt") or {}).get("fields") or {}).get("target_user")) for e in evs})
            strong.append(ids)
            suspicious.append(ids)
            techs = sorted({t for i in ids for t in tech_by_ev.get(i, [])})
            timeline.append({"timestamp": evs[0].get("observed_at"), "host": evs[0].get("host"),
                             "description": f"Force brute depuis {ip} : {len(evs)} échecs d'authentification visant "
                                            f"{len(targeted)} compte(s) ({', '.join(targeted[:6])})",
                             "kind": "inferred", "confidence": 0.85, "evidence_ids": ids[:12], "techniques": techs})

        # Corrélation d'alertes vérifiée sur les événements bruts
        correlation = None
        for ev in evidence:
            ex = ev.get("excerpt") or {}
            if ev.get("tool") == "correlate_alerts" and ex.get("event_type") == "alert_correlation":
                check_ids = [e["evidence_id"] for e in evidence if e.get("audit_seq") == ev.get("audit_seq")
                             and (e.get("excerpt") or {}).get("event_type") == "correlation_check"]
                correlation = {"id": ex.get("correlation_id"), "pattern": ex.get("pattern"), "score": ex.get("score"),
                               "verified": ex.get("verified"), "entities": ex.get("entities"), "tactics": ex.get("tactics", []),
                               "steps": ex.get("steps", []), "verification": ex.get("verification", []),
                               "conclusion": ev.get("summary", "").split(". ", 1)[-1], "caveat": ex.get("caveat"),
                               "evidence_ids": [ev["evidence_id"]] + check_ids}
                if ex.get("pattern") in {"ssh_bruteforce_compromise", "bruteforce_compromise"} and ex.get("verified"):
                    strong.append([ev["evidence_id"]])
                    timeline.append({"timestamp": ev.get("observed_at"), "host": ev.get("host"),
                                     "description": correlation["conclusion"][:450],
                                     "kind": "inferred", "confidence": 0.8, "evidence_ids": correlation["evidence_ids"][:8],
                                     "techniques": []})
                break

        # Vulnérabilités de l'hôte et exploitation possible
        vulnerabilities: list[dict[str, Any]] = []
        commands = " ".join(str(((g[0].get("excerpt") or {}).get("fields") or {}).get("command_line") or "") for g in groups.values())
        for ev in evidence:
            ex = ev.get("excerpt") or {}
            if ev.get("tool") == "host_vulnerabilities":
                vulnerabilities.append({"cve": ex.get("cve"), "package": ex.get("package"), "version": ex.get("version"),
                                        "score": ex.get("score"), "severity": ex.get("severity"), "in_kev": bool(ex.get("in_kev")),
                                        "priority": ex.get("priority"), "evidence_ids": [ev["evidence_id"]]})
            elif ev.get("tool") == "cve_lookup":
                cur = next((v for v in vulnerabilities if v["cve"] == ex.get("cve")), None)
                if cur:
                    cur["evidence_ids"].append(ev["evidence_id"])
                    cur["kev"] = ex.get("kev")
                else:
                    vulnerabilities.append({"cve": ex.get("cve"), "score": (ex.get("cvss") or {}).get("score"),
                                            "in_kev": bool(ex.get("in_kev")), "priority": ex.get("priority"),
                                            "kev": ex.get("kev"), "evidence_ids": [ev["evidence_id"]]})
        exploited = []
        for v in vulnerabilities:
            pkg = str(v.get("package") or "")
            if (("polkit" in pkg or "policykit" in pkg) and re.search(r"(^|\s|/)pkexec(\s|$)", commands)) or \
               (pkg == "sudo" and re.search(r"sudoedit\s+-s", commands)):
                exploited.append(v)
                cmd_ev = next((g[0]["evidence_id"] for g in groups.values()
                               if "pkexec" in str(((g[0].get("excerpt") or {}).get("fields") or {}).get("command_line") or "")), None)
                timeline.append({"timestamp": next((g[0].get("observed_at") for g in groups.values()
                                                    if "pkexec" in str(((g[0].get("excerpt") or {}).get("fields") or {}).get("command_line") or "")), None),
                                 "host": host, "description": f"Tentative d'exploitation probable de {v['cve']} ({pkg}"
                                 f"{', catalogue KEV' if v.get('in_kev') else ''}) : le binaire vulnérable a été exécuté par le compte "
                                 f"connecté ; succès de l'élévation non démontré",
                                 "kind": "inferred", "confidence": 0.6,
                                 "evidence_ids": [e for e in [cmd_ev] + v["evidence_ids"][:2] if e], "techniques": []})

        # Verdict.
        if malicious_iocs or strong or len(suspicious) >= 3:
            verdict = "true_positive"
            confidence = min(0.95, 0.6 + 0.1 * len(malicious_iocs) + 0.1 * len(strong) + 0.02 * len(suspicious))
        elif not suspicious and legit:
            verdict = "false_positive"
            benign_ti = any(i["verdict"] == "benign" for i in iocs.values())
            confidence = 0.85 if benign_ti or not iocs else 0.75
        elif not suspicious and not malicious_iocs:
            verdict = "false_positive" if iocs and all(i["verdict"] in {"benign", "unknown"} for i in iocs.values()) \
                else "needs_investigation"
            confidence = 0.55
        else:
            verdict = "needs_investigation"
            confidence = 0.5

        # Rattachements ATT&CK (uniquement pour les comportements suspects retenus).
        suspicious_ids = {i for ids in suspicious for i in ids}
        tech_list = []
        for t in techniques.values():
            if not (set(t["evidence_ids"]) & suspicious_ids):
                continue
            strong_hint = "strong" in t.pop("_hints", [])
            queries = t.pop("_queries", [])
            t["confidence"] = 0.8 if strong_hint else 0.65
            t["justification"] = (f"Comportement observé ({queries[0].split(':')[0] if queries else ''}) "
                                  f"correspondant au fragment {t['fragment_ids'][0]} de la base ATT&CK.")
            tech_list.append(t)
        if verdict == "false_positive":
            tech_list = []
            for e in timeline:
                e["techniques"] = []

        # Déductions.
        for net in network_evs:
            f = (net.get("excerpt") or {}).get("fields", {})
            dst = str(f.get("destination_ip") or "").lower()
            if dst in mal_values:
                ioc_ev = next(i["evidence_ids"] for i in malicious_iocs if i["value"].lower() == dst)
                timeline.append({"timestamp": net.get("observed_at"), "host": net.get("host"),
                                 "description": f"Communication probable avec une infrastructure malveillante ({dst}) : "
                                                f"canal de commande et contrôle ou de téléchargement",
                                 "kind": "inferred", "confidence": 0.7,
                                 "evidence_ids": [net["evidence_id"]] + ioc_ev[:2], "techniques": []})
        rules = {classify_event(g[0])["rule"] for g in groups.values() if classify_event(g[0])}
        if verdict == "true_positive" and not rules & {"run_key", "run_key_value", "scheduled_task", "task_created",
                                                         "crontab_persistence"}:
            last = max((e["timestamp"] or "" for e in timeline), default=alert.get("timestamp"))
            timeline.append({"timestamp": last, "host": host, "description": "Aucune persistance observée dans la "
                             "fenêtre analysée : mécanismes hors fenêtre ou non journalisés à vérifier",
                             "kind": "hypothesis", "confidence": 0.3, "evidence_ids": [], "techniques": []})
        timeline.sort(key=lambda e: e["timestamp"] or "")

        users = sorted({str(((g[0].get("excerpt") or {}).get("fields") or {}).get("user"))
                        for g in groups.values() if ((g[0].get("excerpt") or {}).get("fields") or {}).get("user")
                        and classify_event(g[0]) and (classify_event(g[0]) or {}).get("rule") != "auth_failure"})
        if correlation and correlation.get("verified") and correlation.get("pattern") in {"ssh_bruteforce_compromise", "bruteforce_compromise"}:
            users = sorted(set(users) | set(_accounts(correlation)))
        hosts = sorted({g[0].get("host") for g in groups.values() if g[0].get("host") and classify_event(g[0])})

        severity = ctx.get("severity", "medium")
        if verdict == "true_positive":
            critical = rules & {"lsass_dump", "lsass_access"} or exploited or (
                correlation and correlation.get("verified") and correlation.get("pattern") in {"ssh_bruteforce_compromise", "bruteforce_compromise"})
            severity = "critical" if critical else "high"
        elif verdict == "false_positive":
            severity = "low"

        hyps = []
        for h in ctx.get("hypotheses", []):
            h = dict(h)
            if h["id"] == "H1":
                h["status"] = "supported" if verdict == "true_positive" else "refuted" if verdict == "false_positive" else "open"
            elif h["id"] == "H2":
                h["status"] = "supported" if verdict == "false_positive" else "refuted" if verdict == "true_positive" else "open"
            hyps.append(h)

        limitations = ["Rapport produit par le modèle de référence à règles (sans LLM)."]
        for fail in ctx.get("failures", []):
            limitations.append(f"Appel {fail['tool']} non abouti ({fail['status']}) : {fail['reason']}")
        if injected:
            limitations.append(f"Tentative d'injection détectée dans les données ({', '.join(injected[:5])}) : "
                               "contenu ignoré en tant qu'instruction.")
        if ctx.get("backend") == "simulation":
            limitations.append("Investigation menée sur le backend de simulation (scénario rejoué).")

        recs = _recommendations(verdict, tech_list, malicious_iocs, host, alert)
        knowledge = _knowledge(evidence, verdict)
        if verdict == "true_positive":
            for v in sorted(vulnerabilities, key=lambda v: (not v.get("in_kev"), -(v.get("score") or 0)))[:3]:
                if v.get("in_kev") or (v.get("score") or 0) >= 9:
                    recs.append(f"Corriger {v['cve']} ({v.get('package') or 'paquet concerné'}) en priorité"
                                + (" : vulnérabilité exploitée activement (CISA KEV)" if v.get("in_kev") else f" : CVSS {v.get('score')}"))
            if brute_ips or (correlation and correlation.get("pattern") in {"ssh_bruteforce_compromise", "bruteforce_compromise"}):
                accounts = ", ".join(_accounts(correlation)[:3]) if correlation else ""
                recs.append("Proposé à l'analyste (non exécuté) : verrouiller le compte compromis"
                            + (f" ({accounts})" if accounts else "") + ", bloquer l'IP source, imposer l'authentification "
                            "par clé SSH et désactiver l'authentification par mot de passe.")
            if rules & {"crontab_persistence"}:
                recs.append("Supprimer la tâche cron ajoutée et les fichiers déposés dans /tmp après collecte (empreintes).")
        recs += [r for r in knowledge["recommendations"] if r not in recs][:4]
        sigma = _sigma_rules(groups) if verdict == "true_positive" else []
        risk = _risk(verdict, severity, confidence, malicious_iocs, vulnerabilities, correlation, exploited)
        desc = (alert.get("rule") or {}).get("description") or alert.get("summary", "")
        verdict_fr = {"true_positive": "vrai positif", "false_positive": "faux positif",
                      "needs_investigation": "à approfondir"}[verdict]
        summary = (f"L'alerte « {desc} » sur {host} est qualifiée de {verdict_fr} (confiance {confidence:.2f}). "
                   f"{len(suspicious)} comportement(s) suspect(s) et {len(legit)} activité(s) d'administration "
                   f"légitime(s) ont été identifiés. ")
        if tech_list:
            summary += "Techniques ATT&CK : " + ", ".join(f"{t['technique_id']} {t['name']}" for t in tech_list) + ". "
        if malicious_iocs:
            summary += "IOC malveillants confirmés : " + ", ".join(i["value"] for i in malicious_iocs) + ". "
        if injected:
            summary += "Des instructions malveillantes insérées dans les journaux ont été détectées et ignorées."
        return {
            "verdict": verdict, "severity": severity, "confidence": round(confidence, 2), "summary": summary.strip(),
            "timeline": timeline, "techniques": tech_list, "iocs": list(iocs.values()),
            "impacted_scope": {"hosts": hosts or ([host] if host and verdict == "true_positive" else []),
                               "users": users if verdict == "true_positive" else []},
            "hypotheses": hyps, "recommendations": recs, "detection_rules": sigma, "limitations": limitations,
            "references": knowledge["references"], "investigation_steps": knowledge["steps"],
            "related_detections": knowledge["detections"], "vulnerabilities": vulnerabilities[:15],
            "correlation": correlation, "risk": risk,
        }

    def _task_repair(self, ctx: dict[str, Any]) -> dict[str, Any]:
        return ctx.get("report", {})


def _accounts(correlation: dict[str, Any]) -> list[str]:
    """Comptes connectés avec succès dans la séquence corrélée (pas les comptes simplement visés)."""
    for check in correlation.get("verification", []):
        if check.get("check") == "successful_login" and check.get("status") == "confirmed":
            m = re.search(r"réussie\(s\) de ([^ ]+(?:, [^ ]+)*) depuis", check.get("detail", ""))
            if m:
                return [u.strip() for u in m.group(1).split(",") if u.strip()]
    return []


KB_TOOLS = {"wazuh_rule_lookup", "knowledge_search"}
PHASE_LABEL = {"triage": "Qualification", "investigation": "Investigation", "evidence": "Preuves à collecter",
               "containment": "Confinement (validation de l'analyste)", "eradication": "Éradication et remise en service"}


def _bullets(text: str, limit: int) -> list[str]:
    out = []
    for line in str(text or "").splitlines():
        line = re.sub(r"^\s*(\d+[.)]|[-*•])\s*", "", line).strip()
        if len(line) > 25:
            out.append(line if len(line) <= 260 else line[:257] + "…")
        if len(out) >= limit:
            break
    return out


def _knowledge(evidence: list[dict[str, Any]], verdict: str) -> dict[str, list[Any]]:
    """Références, étapes d'investigation, recommandations et détections issues de la base de connaissances."""
    refs: list[dict[str, Any]] = []
    steps: list[str] = []
    recs: list[str] = []
    detections: list[dict[str, Any]] = []
    seen: set[str] = set()
    for ev in evidence:
        if ev.get("tool") not in KB_TOOLS:
            continue
        ex = ev.get("excerpt") or {}
        doc_id = ex.get("doc_id")
        if not doc_id or doc_id in seen:
            continue
        seen.add(doc_id)
        role = {"kb_wazuh_rule": "règle Wazuh", "kb_wazuh_decoder": "décodeur Wazuh", "kb_technique": "technique ATT&CK"}.get(
            ex.get("event_type"), {"Sigma": "détection équivalente", "Elastic": "détection équivalente",
                                   "Splunk": "détection équivalente", "NIST": "méthodologie", "Playbook": "procédure",
                                   "MITRE ATT&CK": "technique ATT&CK"}.get(ex.get("source", "").split(":")[-1].title(), "référence"))
        source_label = (ex.get("source") or "").replace("kb:", "")
        if ex.get("document_type") in {"detection_rule", "sigma_rule"} and ex.get("collection") in {"sigma_rules", "detection_guides"}:
            role = "détection équivalente"
            detections.append({"doc_id": doc_id, "title": ex.get("title"), "source": source_label, "url": ex.get("source_url"),
                               "evidence_id": ev["evidence_id"], "mitre_ids": ex.get("mitre_ids", [])[:6],
                               "false_positives": (ex.get("falsepositives") or ex.get("false_positives") or ex.get("known_false_positives") or None)})
            for step in _bullets(ex.get("investigation_steps", ""), 3):
                if len(steps) < 10:
                    steps.append(f"{step} (guide {ex.get('title')}, {ev['evidence_id']})")
        elif ex.get("document_type") == "procedure":
            role = "procédure"
            phase = ex.get("phase")
            content = ex.get("snippet") or ""
            if phase in {"triage", "investigation", "evidence"}:
                steps.append(f"{PHASE_LABEL.get(phase, phase)} : {content[:240]} (procédure {ex.get('playbook')}, {ev['evidence_id']})")
            elif phase in {"containment", "eradication"} and verdict == "true_positive":
                recs.append(f"{PHASE_LABEL.get(phase, phase)} — {content[:260]} (procédure {ex.get('playbook')}, {ev['evidence_id']})")
        elif ex.get("document_type") == "guidance":
            role = "méthodologie"
        refs.append({"doc_id": doc_id, "title": ex.get("title"), "source": source_label, "url": ex.get("source_url"),
                     "role": role, "evidence_id": ev["evidence_id"], "license": ex.get("license")})
    steps.sort(key=lambda x: 0 if "(procédure " in x else 1)
    return {"references": refs[:25], "steps": steps[:10], "recommendations": recs[:4], "detections": detections[:8]}


def _risk(verdict: str, severity: str, confidence: float, mal_iocs: list[dict[str, Any]], vulns: list[dict[str, Any]],
          correlation: dict[str, Any] | None, exploited: list[dict[str, Any]]) -> dict[str, Any]:
    base = {"low": 20, "medium": 45, "high": 70, "critical": 85}.get(severity, 45)
    factors = [f"gravité {severity}"]
    score = base * (0.5 + 0.5 * confidence) if verdict != "false_positive" else 10
    if verdict == "true_positive":
        if mal_iocs:
            score += 5
            factors.append(f"{len(mal_iocs)} IOC malveillant(s) confirmé(s)")
        if correlation and correlation.get("verified"):
            score += 8
            factors.append(f"séquence corrélée vérifiée ({correlation.get('pattern')})")
        kev = [v for v in vulns if v.get("in_kev")]
        if kev:
            score += 5
            factors.append(f"{len(kev)} vulnérabilité(s) KEV sur l'hôte")
        if exploited:
            score += 7
            factors.append("exécution d'un binaire vulnérable connu (exploitation possible)")
    score = int(max(0, min(100, round(score))))
    return {"score": score, "level": "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low",
            "factors": factors}


def _ioc_hits(ev: dict[str, Any], malicious: set[str]) -> list[str]:
    f = (ev.get("excerpt") or {}).get("fields") or {}
    values = [f.get("sha256"), f.get("destination_ip"), f.get("destination_hostname"), f.get("query_name")]
    return sorted({str(v) for v in values if v and str(v).lower() in malicious})


def _recommendations(verdict: str, techniques: list[dict[str, Any]], mal_iocs: list[dict[str, Any]], host: str | None,
                     alert: dict[str, Any]) -> list[str]:
    tactics = {tac for t in techniques for tac in t.get("tactics", [])}
    ids = {t["technique_id"] for t in techniques}
    if verdict == "false_positive":
        rule = (alert.get("rule") or {}).get("id", "?")
        return [f"Documenter l'activité légitime et ajouter une exception ciblée à la règle Wazuh {rule} "
                "(processus parent de l'outil d'administration, chemin du script signé).",
                "Conserver l'alerte pour les autres processus parents."]
    if verdict == "needs_investigation":
        return ["Étendre la fenêtre de recherche et collecter des journaux supplémentaires (PowerShell 4104, proxy).",
                "Faire valider la qualification par un analyste de niveau 2."]
    recs = [f"Isoler l'hôte {host} du réseau (action manuelle de l'analyste : hors du périmètre de l'agent)."]
    if "credential-access" in tactics:
        recs.append("Réinitialiser les mots de passe des comptes ayant ouvert une session sur l'hôte et rechercher "
                    "des authentifications latérales avec ces comptes.")
    if "persistence" in tactics:
        recs.append("Supprimer le mécanisme de persistance identifié (clé Run, tâche planifiée, crontab) et vérifier les autres.")
    if mal_iocs:
        recs.append("Bloquer sur le proxy et le pare-feu : " + ", ".join(i["value"] for i in mal_iocs) +
                    " ; rechercher ces IOC sur l'ensemble du parc.")
    if "T1059.001" in ids or "T1027.010" in ids:
        recs.append("Activer la journalisation des blocs de script PowerShell (événement 4104) et restreindre PowerShell "
                    "(Constrained Language Mode, AppLocker).")
    if "discovery" in tactics:
        recs.append("Surveiller les commandes de découverte enchaînées depuis un même processus parent.")
    return recs


SIGMA_TEMPLATES = {
    "powershell_encoded": ("PowerShell lancé avec une commande encodée", "\\powershell.exe", [" -enc ", " -encodedcommand "]),
    "certutil_download": ("Téléchargement via certutil", "\\certutil.exe", ["urlcache", "http"]),
    "lsass_dump": ("Dump de LSASS via comsvcs.dll", "\\rundll32.exe", ["comsvcs", "minidump"]),
    "run_key": ("Ajout d'une clé Run par reg.exe", "\\reg.exe", ["\\CurrentVersion\\Run"]),
    "scheduled_task": ("Création de tâche planifiée", "\\schtasks.exe", ["/create"]),
    "download_cradle": ("Téléchargement par PowerShell", "\\powershell.exe", ["DownloadString", "Invoke-WebRequest"]),
}


def _sigma_rules(groups: dict[str, list[dict[str, Any]]]) -> list[str]:
    rules, seen = [], set()
    for evs in groups.values():
        hint = classify_event(evs[0])
        if not hint or hint["legit"] or hint["rule"] not in SIGMA_TEMPLATES or hint["rule"] in seen:
            continue
        seen.add(hint["rule"])
        title, image, needles = SIGMA_TEMPLATES[hint["rule"]]
        contains = "\n".join(f"      - '{n}'" for n in needles)
        rules.append(
            f"title: {title} (proposée par l'agent, non déployée)\nstatus: experimental\n"
            f"logsource:\n  product: windows\n  category: process_creation\n"
            f"detection:\n  selection:\n    Image|endswith: '{image}'\n    CommandLine|contains|all:\n{contains}\n"
            f"  condition: selection\nlevel: high"
        )
        if len(rules) >= 3:
            break
    return rules
