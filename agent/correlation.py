"""Agent de corrélation d'alertes : relie les alertes Wazuh qui partagent un hôte, une adresse IP
ou un compte dans une fenêtre de temps, reconnaît des séquences d'attaque et vérifie chaque
étape sur les événements bruts (wazuh-archives-*).

    alertes (wazuh-alerts-*) ── entités (hôte, IP source, comptes) ── grappe (union par entité partagée)
        └─ séquences reconnues (ex. force brute -> connexion réussie -> activité post-authentification)
            └─ vérifications sur les événements bruts -> conclusion prudente

Une séquence d'alertes ne prouve pas une compromission : la conclusion indique ce qui a été
vérifié et ce qui reste à confirmer par l'analyste.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from connectors.base import parse_iso
from gateway.observables import is_internal_ip
from gateway.tool_schemas import CorrelateAlertsArgs, SearchLogsArgs

ALERTS_INDEX = "wazuh-alerts-*"
ARCHIVES_INDEX = "wazuh-archives-*"
CAVEAT = ("La séquence d'alertes ne prouve pas à elle seule une compromission : chaque étape doit être confirmée "
          "sur les événements bruts et l'activité doit être attribuée (titulaire légitime du compte ou attaquant).")

BRUTE_FORCE_RULES = {"5710", "5712", "5716", "5720", "5758", "5760", "5763", "5503", "5551", "2502", "60122", "60204"}
SUCCESS_RULES = {"5715", "5501", "60106", "92652"}
POST_AUTH_RULES = {"5402", "5403", "80792", "5902", "100240", "100241", "100242", "2830", "2832", "2833"}
KILL_CHAIN = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
              "privilege-escalation", "stealth", "defense-impairment", "defense-evasion", "credential-access",
              "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]
_SYSTEM_USERS = {"", "-", "root", "system", "nt authority\\system", "local service", "network service", "n/a"}


def _ts(item: dict[str, Any]) -> datetime:
    return parse_iso(item.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _norm_user(u: Any) -> str:
    return str(u or "").split("\\")[-1].strip().lower()


def entities_of(item: dict[str, Any]) -> dict[str, Any]:
    f = item.get("fields") or {}
    ips = {str(f[k]) for k in ("source_ip",) if f.get(k)}
    users = {_norm_user(f.get(k)) for k in ("user", "target_user", "subject_user") if f.get(k)}
    return {"host": (item.get("host") or "").lower() or None, "ips": ips,
            "users": {u for u in users if u not in _SYSTEM_USERS}}


def _rule(item: dict[str, Any]) -> dict[str, Any]:
    return item.get("rule") or {}


def _groups(item: dict[str, Any]) -> set[str]:
    return set(_rule(item).get("groups") or [])


def is_brute_force(item: dict[str, Any]) -> bool:
    return _rule(item).get("id") in BRUTE_FORCE_RULES or bool(_groups(item) & {"authentication_failures", "authentication_failed", "invalid_login"})


def is_success(item: dict[str, Any]) -> bool:
    return _rule(item).get("id") in SUCCESS_RULES or "authentication_success" in _groups(item) or item.get("event_type") == "logon"


def is_post_auth(item: dict[str, Any]) -> bool:
    r = _rule(item)
    return (r.get("id") in POST_AUTH_RULES or item.get("event_type") in {"process_creation", "privilege_command"}
            or int(r.get("level") or 0) >= 7) and not is_brute_force(item) and not is_success(item)


@dataclass
class Step:
    name: str
    label: str
    alerts: list[dict[str, Any]] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "label": self.label, "count": len(self.alerts),
                "first": self.alerts[0]["timestamp"] if self.alerts else None,
                "last": self.alerts[-1]["timestamp"] if self.alerts else None,
                "alert_refs": [a.get("raw_ref") for a in self.alerts][:50],
                "rules": sorted({_rule(a).get("id") for a in self.alerts if _rule(a).get("id")}),
                "techniques": self.techniques}


class AlertCorrelator:
    """`search` : fonction search_logs du connecteur (Wazuh réel ou simulation)."""

    def __init__(self, search: Callable[[SearchLogsArgs], dict[str, Any]],
                 tactics_of: Callable[[str], list[str]] | None = None):
        self.search = search
        self.tactics_of = tactics_of or (lambda _t: [])

    # ---------------------------------------------------------------- collecte
    def _query(self, start: datetime, end: datetime, index: str, **kw: Any) -> list[dict[str, Any]]:
        args = SearchLogsArgs(start=start, end=end, index=index, limit=kw.pop("limit", 500), **kw)
        return list(self.search(args).get("items", []))

    def collect(self, args: CorrelateAlertsArgs) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        start = args.around - timedelta(minutes=args.window_minutes)
        end = args.around + timedelta(minutes=args.window_minutes)
        queries: list[dict[str, Any]] = []
        found: dict[str, dict[str, Any]] = {}

        def run(**kw: Any) -> None:
            items = self._query(start, end, ALERTS_INDEX, **kw)
            queries.append({"index": ALERTS_INDEX, **{k: v for k, v in kw.items()}, "returned": len(items)})
            for it in items:
                found.setdefault(it.get("raw_ref") or f"{it.get('timestamp')}:{it.get('summary')}", it)

        if args.host:
            run(host=args.host)
        if args.src_ip:
            run(ioc=args.src_ip)
        if args.user:
            run(user=args.user)
        # Un pivot : comptes ayant réussi une connexion depuis l'IP suivie, IP source des alertes de l'hôte
        extra_users = {u for it in found.values() if is_success(it) for u in entities_of(it)["users"]} - {_norm_user(args.user)}
        for u in sorted(extra_users)[:3]:
            run(user=u)
        if not args.src_ip:
            ext_ips = {ip for it in found.values() if is_brute_force(it) for ip in entities_of(it)["ips"] if not is_internal_ip(ip)}
            for ip in sorted(ext_ips)[:3]:
                run(ioc=ip)
        alerts = sorted((a for a in found.values() if a.get("rule")), key=_ts)
        return alerts, queries

    # ---------------------------------------------------------------- grappes
    @staticmethod
    def cluster(alerts: list[dict[str, Any]], seed: dict[str, Any] | None) -> list[dict[str, Any]]:
        """Grappe connexe autour de la graine : deux alertes sont liées si elles partagent l'hôte et
        (l'IP source ou un compte), ou une IP source externe, ou un compte non système."""
        if not alerts:
            return []
        parent = list(range(len(alerts)))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        ents = [entities_of(a) for a in alerts]
        for i in range(len(alerts)):
            for j in range(i + 1, len(alerts)):
                a, b = ents[i], ents[j]
                same_host = a["host"] and a["host"] == b["host"]
                shared_ip = a["ips"] & b["ips"]
                ext_ip = {ip for ip in shared_ip if not is_internal_ip(ip)}
                shared_user = a["users"] & b["users"]
                if ext_ip or (same_host and (shared_ip or shared_user)) or (shared_user and not same_host):
                    parent[find(i)] = find(j)
                elif same_host and not a["ips"] and not b["ips"] and not a["users"] and not b["users"]:
                    parent[find(i)] = find(j)
        if seed is not None:
            ref = seed.get("raw_ref")
            idx = next((i for i, a in enumerate(alerts) if a.get("raw_ref") == ref), None)
            if idx is None:
                se = entities_of(seed)
                idx = next((i for i, e in enumerate(ents) if (e["ips"] & se["ips"]) or (e["host"] == se["host"] and e["users"] & se["users"])), 0)
            root = find(idx)
        else:
            sizes: dict[int, int] = {}
            for i in range(len(alerts)):
                sizes[find(i)] = sizes.get(find(i), 0) + 1
            root = max(sizes, key=sizes.get)
        members = [a for i, a in enumerate(alerts) if find(i) == root]
        # Les alertes du même hôte postérieures à une connexion réussie suivie sont rattachées
        logins = [a for a in members if is_success(a)]
        if logins:
            hosts = {entities_of(a)["host"] for a in logins}
            t_login = min(_ts(a) for a in logins)
            refs = {a.get("raw_ref") for a in members}
            for a in alerts:
                if a.get("raw_ref") not in refs and entities_of(a)["host"] in hosts and _ts(a) >= t_login and is_post_auth(a):
                    members.append(a)
        return sorted(members, key=_ts)

    # ---------------------------------------------------------------- séquences
    def match_patterns(self, members: list[dict[str, Any]]) -> list[dict[str, Any]]:
        patterns: list[dict[str, Any]] = []
        bf = [a for a in members if is_brute_force(a)]
        if bf:
            attacker_ips = {ip for a in bf for ip in entities_of(a)["ips"]}
            targeted = {u for a in bf for u in entities_of(a)["users"]}
            t_bf = _ts(bf[0])
            success = [a for a in members if is_success(a) and _ts(a) >= t_bf
                       and (entities_of(a)["ips"] & attacker_ips or entities_of(a)["users"] & targeted)
                       and (not entities_of(a)["ips"] or entities_of(a)["ips"] & attacker_ips)]
            steps = [Step("brute_force", "Échecs d'authentification répétés (force brute)", bf, ["T1110"])]
            if success:
                t_ok = _ts(success[0])
                accounts = {u for a in success for u in entities_of(a)["users"]}
                hosts = {entities_of(a)["host"] for a in success}
                steps.append(Step("successful_login", "Connexion réussie depuis la même source", success, ["T1078"]))
                post = [a for a in members if is_post_auth(a) and _ts(a) >= t_ok and entities_of(a)["host"] in hosts]
                if post:
                    techs = sorted({t for a in post for t in (_rule(a).get("mitre") or [])})
                    steps.append(Step("post_auth_activity", "Activité après authentification (commandes, persistance, élévation)",
                                      post, techs))
                pattern = {"id": "ssh_bruteforce_compromise" if any("sshd" in _groups(a) for a in bf + success) else "bruteforce_compromise",
                           "name": "Force brute, connexion réussie puis activité post-authentification",
                           "steps": [s.to_dict() for s in steps], "completeness": round(len(steps) / 3, 2),
                           "entities": {"source_ips": sorted(attacker_ips), "accounts": sorted(accounts),
                                        "targeted_accounts": sorted(targeted)[:20], "hosts": sorted(h for h in hosts if h)}}
            else:
                pattern = {"id": "bruteforce_attempt", "name": "Tentative de force brute sans connexion réussie observée",
                           "steps": [s.to_dict() for s in steps], "completeness": round(1 / 3, 2),
                           "entities": {"source_ips": sorted(attacker_ips), "targeted_accounts": sorted(targeted)[:20],
                                        "hosts": sorted({entities_of(a)["host"] for a in bf if entities_of(a)["host"]})}}
            patterns.append(pattern)

        # Séquence multi-étapes sur un hôte : tactiques ATT&CK distinctes, dans l'ordre de la kill chain
        by_host: dict[str, list[dict[str, Any]]] = {}
        for a in members:
            if int(_rule(a).get("level") or 0) >= 7 and not is_brute_force(a):
                by_host.setdefault(entities_of(a)["host"] or "?", []).append(a)
        for host, items in by_host.items():
            tactic_seq: list[tuple[str, dict[str, Any]]] = []
            for a in items:
                for t in _rule(a).get("mitre") or []:
                    for ta in self.tactics_of(t):
                        tactic_seq.append((ta, a))
            distinct = list(dict.fromkeys(ta for ta, _ in tactic_seq))
            distinct_alerts = {a.get("raw_ref") for _, a in tactic_seq}
            if len(distinct) >= 2 and len(distinct_alerts) >= 2:
                ordered = sorted(distinct, key=lambda x: KILL_CHAIN.index(x) if x in KILL_CHAIN else 99)
                patterns.append({"id": "multi_stage_host", "name": f"Activité multi-étapes sur {host}",
                                 "steps": [Step(ta, ta, [a for t2, a in tactic_seq if t2 == ta],
                                                sorted({t for t2, a in tactic_seq if t2 == ta for t in (_rule(a).get("mitre") or [])})).to_dict()
                                           for ta in ordered],
                                 "completeness": round(min(1.0, len(distinct) / 4), 2), "entities": {"hosts": [host]}})
        return patterns

    # ---------------------------------------------------------------- vérification
    def verify(self, pattern: dict[str, Any], window: tuple[datetime, datetime]) -> list[dict[str, Any]]:
        if pattern["id"] not in {"ssh_bruteforce_compromise", "bruteforce_compromise", "bruteforce_attempt"}:
            return self._verify_generic(pattern, window)
        checks: list[dict[str, Any]] = []
        ents = pattern["entities"]
        hosts = ents.get("hosts") or [None]
        host = hosts[0]
        ips = ents.get("source_ips") or []
        start, end = window
        steps = {s["name"]: s for s in pattern["steps"]}
        failures: list[dict[str, Any]] = []
        for ip in ips[:3]:
            failures += self._query(start, end, ARCHIVES_INDEX, ioc=ip, host=host, event_types=["logon_failed"])
        users = sorted({_norm_user((f.get("fields") or {}).get("user") or (f.get("fields") or {}).get("target_user")) for f in failures} - {""})
        checks.append({"check": "brute_force_events", "label": "Échecs d'authentification dans les événements bruts",
                       "status": "confirmed" if len(failures) >= 5 else ("partial" if failures else "not_found"),
                       "detail": f"{len(failures)} échec(s) depuis {', '.join(ips) or '?'} visant {len(users)} compte(s) : {', '.join(users[:8])}",
                       "evidence": [f.get("raw_ref") for f in failures][:20],
                       "query": {"index": ARCHIVES_INDEX, "ioc": ips[:3], "host": host, "event_types": ["logon_failed"]}})
        if "successful_login" not in steps:
            checks.append({"check": "successful_login", "label": "Connexion réussie depuis la même source",
                           "status": "not_found", "detail": "aucune alerte de connexion réussie corrélée", "evidence": [], "query": {}})
            return checks
        t_first_fail = min((_ts(f) for f in failures), default=start)
        logons: list[dict[str, Any]] = []
        for ip in ips[:3]:
            logons += [e for e in self._query(t_first_fail, end, ARCHIVES_INDEX, ioc=ip, host=host, event_types=["logon"])]
        logons.sort(key=_ts)
        accounts = sorted({_norm_user((e.get("fields") or {}).get("target_user")) for e in logons} - {""})
        methods = sorted({(e.get("fields") or {}).get("auth_method") for e in logons} - {None})
        checks.append({"check": "successful_login", "label": "Connexion réussie depuis la même source",
                       "status": "confirmed" if logons else "not_found",
                       "detail": (f"{len(logons)} connexion(s) réussie(s) de {', '.join(accounts)} depuis {', '.join(ips)}"
                                  + (f" (méthode : {', '.join(methods)})" if methods else "")) if logons else
                       "aucune connexion réussie depuis la source dans les événements bruts",
                       "evidence": [e.get("raw_ref") for e in logons][:10],
                       "query": {"index": ARCHIVES_INDEX, "ioc": ips[:3], "host": host, "event_types": ["logon"]}})
        if not logons:
            return checks
        t_login = _ts(logons[0])
        ordered = any(_ts(f) <= t_login for f in failures)
        checks.append({"check": "chronology", "label": "Ordre chronologique : échecs puis succès",
                       "status": "confirmed" if ordered else "inconclusive",
                       "detail": f"premier échec {_iso(t_first_fail)}, connexion réussie {_iso(t_login)}",
                       "evidence": [], "query": {}})
        # Attribution des commandes au compte : uid de la session (PAM), puis auid des commandes
        sessions = self._query(t_login - timedelta(seconds=5), t_login + timedelta(minutes=2), ARCHIVES_INDEX, host=host,
                               event_types=["session_opened"])
        uids = {str((s.get("fields") or {}).get("uid")) for s in sessions
                if _norm_user((s.get("fields") or {}).get("target_user")) in accounts and (s.get("fields") or {}).get("uid")}
        activity = self._query(t_login, min(end, t_login + timedelta(hours=2)), ARCHIVES_INDEX, host=host,
                               event_types=["process_creation", "privilege_command"])
        attributed = [e for e in activity
                      if str((e.get("fields") or {}).get("auid")) in uids
                      or _norm_user((e.get("fields") or {}).get("user")) in accounts]
        commands = [str((e.get("fields") or {}).get("command_line") or "")[:120] for e in attributed]
        checks.append({"check": "post_auth_activity", "label": "Commandes exécutées par le compte après la connexion",
                       "status": "confirmed" if attributed else ("not_found" if not activity else "inconclusive"),
                       "detail": (f"{len(attributed)} commande(s) attribuée(s) à {', '.join(accounts)} (uid {', '.join(sorted(uids)) or '?'}) : "
                                  + "; ".join(commands[:6])) if attributed else
                       f"{len(activity)} commande(s) sur l'hôte, aucune attribuée au compte connecté",
                       "evidence": [e.get("raw_ref") for e in attributed][:20],
                       "query": {"index": ARCHIVES_INDEX, "host": host, "event_types": ["session_opened", "process_creation", "privilege_command"]}})
        return checks

    def _verify_generic(self, pattern: dict[str, Any], window: tuple[datetime, datetime]) -> list[dict[str, Any]]:
        checks = []
        for step in pattern["steps"][:6]:
            host = (pattern.get("entities", {}).get("hosts") or [None])[0]
            first = parse_iso(step.get("first"))
            if first is None:
                continue
            raw = self._query(first - timedelta(seconds=2), first + timedelta(seconds=2), ARCHIVES_INDEX,
                              host=host if host and host != "?" else None)
            checks.append({"check": f"raw_event:{step['name']}", "label": f"Événement brut de l'étape « {step['label']} »",
                           "status": "confirmed" if raw else "not_found",
                           "detail": raw[0].get("summary", "")[:200] if raw else "aucun événement brut à l'instant de l'alerte",
                           "evidence": [e.get("raw_ref") for e in raw][:5],
                           "query": {"index": ARCHIVES_INDEX, "host": host, "around": step.get("first")}})
        return checks

    # ---------------------------------------------------------------- synthèse
    def correlate(self, args: CorrelateAlertsArgs, seed: dict[str, Any] | None = None) -> dict[str, Any]:
        alerts, queries = self.collect(args)
        members = self.cluster(alerts, seed)
        patterns = self.match_patterns(members)
        order = {"ssh_bruteforce_compromise": 0, "bruteforce_compromise": 1, "multi_stage_host": 2, "bruteforce_attempt": 3}
        patterns.sort(key=lambda p: (-p["completeness"], order.get(p["id"], 9)))
        window = (args.around - timedelta(minutes=args.window_minutes), args.around + timedelta(minutes=args.window_minutes))
        best = patterns[0] if patterns else None
        checks = self.verify(best, window) if best else []
        confirmed = sum(1 for c in checks if c["status"] == "confirmed")
        max_level = max((int(_rule(a).get("level") or 0) for a in members), default=0)
        tactics = sorted({ta for a in members for t in (_rule(a).get("mitre") or []) for ta in self.tactics_of(t)})
        score = 0
        if best:
            score = int(min(100, 35 * best["completeness"] + 25 * (confirmed / max(1, len(checks))) + 3 * len(tactics)
                            + 2 * max_level + (10 if len(members) >= 3 else 0)))
        verified = bool(checks) and all(c["status"] == "confirmed" for c in checks)
        conclusion = self._conclusion(best, checks, verified)
        ents = [entities_of(a) for a in members]
        digest = hashlib.sha256("|".join(sorted(str(a.get("raw_ref")) for a in members)).encode()).hexdigest()[:10]
        return {
            "id": f"COR-{digest}",
            "window": {"start": _iso(window[0]), "end": _iso(window[1]), "minutes": args.window_minutes},
            "seed": {"raw_ref": (seed or {}).get("raw_ref"), "rule_id": _rule(seed or {}).get("id"),
                     "host": args.host, "src_ip": args.src_ip, "user": args.user},
            "entities": {"hosts": sorted({e["host"] for e in ents if e["host"]}),
                         "source_ips": sorted({ip for e in ents for ip in e["ips"]}),
                         "users": sorted({u for e in ents for u in e["users"]})},
            "alerts": [{"raw_ref": a.get("raw_ref"), "timestamp": a.get("timestamp"), "host": a.get("host"),
                        "rule_id": _rule(a).get("id"), "level": _rule(a).get("level"), "description": _rule(a).get("description"),
                        "mitre": _rule(a).get("mitre") or [], "summary": a.get("summary"),
                        "step": self._step_of(a, best)} for a in members],
            "candidates": len(alerts),
            "patterns": patterns,
            "best_pattern": best["id"] if best else None,
            "verification": checks,
            "verified": verified,
            "score": score,
            "severity": "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low",
            "tactics": tactics,
            "conclusion": conclusion,
            "caveat": CAVEAT,
            "queries": queries,
        }

    @staticmethod
    def _step_of(alert: dict[str, Any], pattern: dict[str, Any] | None) -> str | None:
        if not pattern:
            return None
        for s in pattern["steps"]:
            if alert.get("raw_ref") in s["alert_refs"]:
                return s["name"]
        return None

    @staticmethod
    def _conclusion(best: dict[str, Any] | None, checks: list[dict[str, Any]], verified: bool) -> str:
        if not best:
            return "Aucune séquence d'attaque reconnue parmi les alertes corrélées."
        status = {c["check"]: c for c in checks}
        if best["id"] in {"ssh_bruteforce_compromise", "bruteforce_compromise"}:
            ents = best["entities"]
            acct, ips = ", ".join(ents.get("accounts", [])) or "?", ", ".join(ents.get("source_ips", [])) or "?"
            if verified:
                return (f"Séquence vérifiée sur les événements bruts : force brute depuis {ips}, connexion réussie du compte "
                        f"{acct} depuis la même source, puis commandes exécutées par ce compte. Compromission probable du "
                        f"compte {acct}, à confirmer par l'analyste (attribution de l'activité au titulaire du compte).")
            missing = [c["label"] for c in checks if c["status"] != "confirmed"]
            return (f"Séquence suspecte (force brute depuis {ips} puis connexion de {acct}) ; vérifications non confirmées : "
                    f"{'; '.join(missing) or 'aucune'}. Compromission non établie.")
        if best["id"] == "bruteforce_attempt":
            seen = status.get("brute_force_events", {}).get("status")
            return ("Tentative de force brute " + ("confirmée" if seen == "confirmed" else "à confirmer")
                    + " ; aucune connexion réussie depuis la source n'a été observée dans la fenêtre.")
        return (f"{best['name']} : {len(best['steps'])} tactique(s) ATT&CK distinctes ; "
                + ("événements bruts retrouvés pour chaque étape." if verified else "certaines étapes restent à confirmer."))


def correlation_items(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Éléments de preuve (format des connecteurs) produits par une corrélation."""
    best = next((p for p in result["patterns"] if p["id"] == result.get("best_pattern")), None)
    items = [{
        "source": "correlation", "event_type": "alert_correlation", "timestamp": result["alerts"][0]["timestamp"] if result["alerts"] else None,
        "host": (result["entities"]["hosts"] or [None])[0],
        "summary": (f"Corrélation {result['id']} : {len(result['alerts'])} alerte(s), séquence « {best['name'] if best else 'aucune'} », "
                    f"score {result['score']}/100, vérifiée : {'oui' if result['verified'] else 'non'}. {result['conclusion']}"),
        "correlation_id": result["id"], "pattern": result.get("best_pattern"), "score": result["score"],
        "verified": result["verified"], "entities": result["entities"], "tactics": result["tactics"],
        "verification": [{k: c[k] for k in ("check", "label", "status", "detail")} for c in result["verification"]],
        "steps": best["steps"] if best else [], "caveat": result["caveat"], "raw_ref": result["id"],
    }]
    for c in result["verification"]:
        items.append({"source": "correlation", "event_type": "correlation_check", "timestamp": None,
                      "host": items[0]["host"], "summary": f"Vérification « {c['label']} » : {c['status']} — {c['detail']}",
                      "check": c["check"], "status": c["status"], "evidence_refs": c["evidence"], "raw_ref": f"{result['id']}:{c['check']}"})
    for a in result["alerts"][:40]:
        items.append({"source": "wazuh", "event_type": "wazuh_alert", "timestamp": a["timestamp"], "host": a["host"],
                      "summary": f"[{a.get('step') or 'corrélée'}] {a['summary']}", "rule": {"id": a["rule_id"], "level": a["level"],
                      "description": a["description"], "mitre": a["mitre"]}, "raw_ref": a["raw_ref"],
                      "fields": {}})
    return items
