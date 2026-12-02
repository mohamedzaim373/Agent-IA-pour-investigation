"""Conversion de jeux de données d'évaluation publics en scénarios au format Wazuh.

Ces jeux de données servent à ÉVALUER la plateforme ; ils ne font pas partie de la base de connaissances.
Ils ne sont pas redistribués : chaque utilisateur les télécharge après en avoir accepté les conditions.

- LANL « Comprehensive, Multi-Source Cyber-Security Events » (2015) : auth.txt(.gz) et redteam.txt(.gz).
  Les authentifications deviennent des événements Windows 4624 / 4625 de l'ordinateur de destination ; les
  règles Wazuh 60122 (échec), 60204 (échecs multiples, même source) et 60106 (succès) sont appliquées comme
  le ferait le gestionnaire ; les événements de l'équipe rouge forment la vérité terrain.
- CIC-IDS2017 (fichiers « GeneratedLabelledFlows / TrafficLabelling », avec adresses IP et horodatage) :
  SSH-Patator -> échecs sshd (5760, 5763), FTP-Patator -> vsftpd (11403, 11451), PortScan -> rejets du pare-feu
  (4101, 4151), attaques web -> journaux d'accès (31103 injection SQL, 31105 XSS) ; les autres flux étiquetés sont
  conservés comme événements réseau. Les étiquettes par IP source forment la vérité terrain.

    python -m lab.datasets.convert lanl --auth auth.txt.gz --redteam redteam.txt.gz --start 150000 --end 160000 \\
        --out investigation_lab/datasets/lanl_window.json
    python -m lab.datasets.convert cicids --csv Tuesday-WorkingHours.pcap_ISCX.csv --out investigation_lab/datasets/cic_tuesday.json
    python -m evaluation.run_eval --scenarios investigation_lab/datasets/lanl_window.json

Le scénario produit a le format de lab/scenarios/S*.json : il est rejoué par le backend de simulation, ou
réinjecté dans un Wazuh de laboratoire (les journaux bruts sont dans « logs »).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

LANL_BASE = datetime(2026, 10, 1, 0, 0, 0, tzinfo=timezone.utc)
LOGON_TYPES = {"Network": "3", "Interactive": "2", "RemoteInteractive": "10", "Service": "5", "Batch": "4", "Unlock": "7",
               "NetworkCleartext": "8", "NewCredentials": "9", "CachedInteractive": "11"}
FREQ_WINDOW_S, FREQ_COUNT = 120, 8  # règles de fréquence Wazuh (5763, 60204, 11451 : 8 occurrences ; fenêtre 120 s)


def _open(path: Path) -> io.TextIOBase:
    return gzip.open(path, "rt", encoding="utf-8", errors="replace") if str(path).endswith(".gz") else path.open(encoding="utf-8", errors="replace")


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}+0000"


def synthetic_ip(name: str) -> str:
    """Adresse stable pour un ordinateur anonymisé (LANL ne fournit pas d'IP)."""
    h = hashlib.sha256(name.encode()).digest()
    return f"10.{h[0]}.{h[1]}.{max(1, h[2])}"


class Emitter:
    """Produit les documents (archives et alertes) et applique les règles de fréquence."""

    def __init__(self, sid: str):
        self.sid, self.n, self.logs = sid, 0, []
        self.windows: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)
        self.fired: dict[tuple[str, str], datetime] = {}

    def doc(self, t: datetime, agent: str, data: dict[str, Any], *, decoder: str, full_log: str | None = None,
            rule: dict[str, Any] | None = None, location: str = "EventChannel") -> dict[str, Any]:
        self.n += 1
        d = {"_id": f"{self.sid}-{'alert' if rule else 'evt'}-{self.n:06d}", "timestamp": _iso(t),
             "agent": {"id": hashlib.md5(agent.encode()).hexdigest()[:3], "name": agent, "ip": synthetic_ip(agent)},
             "manager": {"name": "wazuh-siem"}, "decoder": {"name": decoder}, "location": location, "data": data}
        if full_log:
            d["full_log"] = full_log
        if rule:
            d["rule"] = {**rule, "firedtimes": 1}
        self.logs.append(d)
        return d

    def alert(self, base: dict[str, Any], rule_id: str, level: int, description: str, mitre: list[str], groups: list[str]) -> dict[str, Any]:
        self.n += 1
        a = json.loads(json.dumps(base))
        a["_id"] = f"{self.sid}-alert-{self.n:06d}"
        a["rule"] = {"id": rule_id, "level": level, "description": description, "mitre": {"id": mitre}, "groups": groups, "firedtimes": 1}
        self.logs.append(a)
        return a

    def frequency(self, key: tuple[str, str], t: datetime, count: int = FREQ_COUNT, window_s: int = FREQ_WINDOW_S) -> bool:
        """Vrai si l'occurrence déclenche la règle composite (count en window_s, puis 60 s de silence comme « ignore »)."""
        q = self.windows[key]
        q.append(t)
        while q and (t - q[0]).total_seconds() > window_s:
            q.popleft()
        last = self.fired.get(key)
        if len(q) >= count and (last is None or (t - last).total_seconds() > 60):
            self.fired[key] = t
            q.clear()
            return True
        return False


# ------------------------------------------------------------------------------------------------ LANL
def read_lanl_auth(path: Path, start: int, end: int, computers: set[str] | None = None,
                   max_events: int = 200_000) -> Iterator[list[str]]:
    count = 0
    with _open(path) as fh:
        for line in fh:
            parts = line.strip().split(",")
            if len(parts) != 9 or not parts[0].isdigit():
                continue
            t = int(parts[0])
            if t < start:
                continue
            if t > end:
                break
            if computers and parts[3] not in computers and parts[4] not in computers:
                continue
            yield parts
            count += 1
            if count >= max_events:
                break


def read_lanl_redteam(path: Path | None, start: int, end: int) -> list[dict[str, Any]]:
    if not path:
        return []
    out = []
    with _open(path) as fh:
        for line in fh:
            parts = line.strip().split(",")
            if len(parts) == 4 and parts[0].isdigit() and start <= int(parts[0]) <= end:
                out.append({"time": int(parts[0]), "user": parts[1], "src": parts[2], "dst": parts[3]})
    return out


def convert_lanl(auth: Path, redteam: Path | None, *, start: int, end: int, computers: set[str] | None = None,
                 max_events: int = 200_000, base: datetime = LANL_BASE) -> dict[str, Any]:
    red = read_lanl_redteam(redteam, start, end)
    red_keys = {(r["time"], r["user"].lower(), r["src"], r["dst"]) for r in red}
    em = Emitter("LANL")
    key_events, red_alerts = [], []
    for parts in read_lanl_auth(auth, start, end, computers, max_events):
        t_rel, src_user, dst_user, src_c, dst_c, auth_type, logon_type, orientation, result = parts
        if orientation != "LogOn":
            continue
        t = base + timedelta(seconds=int(t_rel))
        user = dst_user.split("@")[0]
        domain = dst_user.split("@")[1] if "@" in dst_user else ""
        success = result == "Success"
        event_id = "4624" if success else "4625"
        data = {"win": {"system": {"providerName": "Microsoft-Windows-Security-Auditing", "eventID": event_id,
                                   "systemTime": t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "computer": dst_c, "channel": "Security"},
                        "eventdata": {"targetUserName": user, "targetDomainName": domain, "logonType": LOGON_TYPES.get(logon_type, "3"),
                                      "authenticationPackageName": auth_type, "workstationName": src_c,
                                      "ipAddress": synthetic_ip(src_c), "subjectUserName": src_user.split("@")[0],
                                      **({} if success else {"status": "0xc000006d", "subStatus": "0xc000006a"})}}}
        raw = em.doc(t, dst_c, data, decoder="windows_eventchannel")
        is_red = (int(t_rel), src_user.lower(), src_c, dst_c) in red_keys
        if is_red:
            key_events.append(raw["_id"])
        if success:
            if is_red or logon_type in {"RemoteInteractive"}:
                a = em.alert(raw, "60106", 3, "Windows Logon Success", ["T1078"], ["windows", "windows_security", "authentication_success"])
                if is_red:
                    red_alerts.append(a)
        else:
            em.alert(raw, "60122", 5, "Logon Failure - Unknown user or bad password", ["T1531"],
                     ["windows", "windows_security", "authentication_failed"])
            if em.frequency((dst_c, src_c), t):
                a = em.alert(raw, "60204", 10, "Multiple Windows Logon Failures", ["T1110"],
                             ["windows", "windows_security", "authentication_failures"])
                if any(r["src"] == src_c for r in red):
                    red_alerts.append(a)
    seed = max(red_alerts, key=lambda a: a["rule"]["level"], default=None) or next(
        (d for d in reversed(em.logs) if d.get("rule") and d["rule"]["level"] >= 10), None) or next((d for d in em.logs if d.get("rule")), None)
    return {
        "id": "LANL", "name": f"LANL — authentifications {start}-{end} s", "dataset": "LANL Comprehensive Multi-Source Cyber-Security Events",
        "description": "Authentifications Windows réelles (anonymisées) et activité de l'équipe rouge (vérité terrain).",
        "alert": seed, "logs": em.logs, "misp": {}, "threat_intel": {},
        "ground_truth": {"verdict": "true_positive" if red else "false_positive", "techniques": ["T1078"] if red else [],
                         "acceptable_techniques": ["T1021", "T1021.002", "T1550.002", "T1110"], "key_events": key_events,
                         "malicious_iocs": [], "redteam": red[:500]},
        "stats": {"events": sum(1 for d in em.logs if not d.get("rule")), "alerts": sum(1 for d in em.logs if d.get("rule")),
                  "redteam_events": len(red)},
    }


# ------------------------------------------------------------------------------------------------ CIC-IDS2017
def _cic_time(value: str) -> datetime | None:
    value = value.strip()
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            t = datetime.strptime(value, fmt)
            # CIC-IDS2017 : heure locale du Nouveau-Brunswick (UTC-3 en juillet), horodatage sans secondes
            return (t + timedelta(hours=3)).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def read_cic(path: Path, max_rows: int = 500_000) -> Iterator[dict[str, str]]:
    with _open(path) as fh:
        reader = csv.reader(fh)
        header = [h.strip() for h in next(reader)]
        for i, row in enumerate(reader):
            if i >= max_rows:
                break
            if len(row) == len(header):
                yield dict(zip(header, (c.strip() for c in row)))


def convert_cicids(paths: Iterable[Path], *, max_rows: int = 500_000, benign_sample: int = 200) -> dict[str, Any]:
    em = Emitter("CIC")
    labels: dict[str, set[str]] = defaultdict(set)
    key_events: list[str] = []
    seen_second: dict[tuple[str, str], int] = defaultdict(int)
    benign = 0
    attack_alerts: list[dict[str, Any]] = []
    for path in paths:
        for row in read_cic(path, max_rows):
            label = row.get("Label", "BENIGN").replace("�", "-").replace("–", "-")
            src, dst = row.get("Source IP", ""), row.get("Destination IP", "")
            t = _cic_time(row.get("Timestamp", ""))
            if not (src and dst and t):
                continue
            # horodatage à la minute : on étale les flux d'une même minute sur 60 s pour garder l'ordre
            k = (src, row.get("Timestamp", ""))
            t = t + timedelta(seconds=min(59, seen_second[k] * 0.5))
            seen_second[k] += 1
            host = f"srv-{dst.replace('.', '-')}"
            dport = row.get("Destination Port", "")
            if label == "BENIGN":
                benign += 1
                if benign > benign_sample:
                    continue
                em.doc(t, host, {"srcip": src, "dstip": dst, "dstport": dport, "protocol": row.get("Protocol", "")},
                       decoder="kernel", full_log=f"flow {src} -> {dst}:{dport} benign", location="netflow")
                continue
            labels[src].add(label)
            if label == "SSH-Patator":
                raw = em.doc(t, host, {"srcip": src, "srcport": row.get("Source Port", ""), "dstuser": "root"}, decoder="sshd",
                             full_log=f"{t:%b %d %H:%M:%S} {host} sshd[2200]: Failed password for root from {src} port {row.get('Source Port', '')} ssh2",
                             location="/var/log/auth.log")
                key_events.append(raw["_id"])
                em.alert(raw, "5760", 5, "sshd: authentication failed.", ["T1110.001", "T1021.004"], ["syslog", "sshd", "authentication_failed"])
                if em.frequency((host, src), t):
                    attack_alerts.append(em.alert(raw, "5763", 10, "sshd: brute force trying to get access to the system. Authentication failed.",
                                                  ["T1110"], ["syslog", "sshd", "authentication_failures"]))
            elif label == "FTP-Patator":
                raw = em.doc(t, host, {"srcip": src, "srcuser": "anonymous"}, decoder="vsftpd",
                             full_log=f"{t:%a %b %d %H:%M:%S %Y} [pid 1201] [ftp] FAIL LOGIN: Client \"{src}\"", location="/var/log/vsftpd.log")
                key_events.append(raw["_id"])
                em.alert(raw, "11403", 5, "vsftpd: Login failed accessing the FTP server.", [], ["syslog", "vsftpd", "authentication_failed"])
                if em.frequency((host, "ftp:" + src), t):
                    attack_alerts.append(em.alert(raw, "11451", 10, "vsftpd: FTP brute force (multiple failed logins).", ["T1110"],
                                                  ["syslog", "vsftpd", "authentication_failures"]))
            elif label == "PortScan":
                raw = em.doc(t, host, {"srcip": src, "dstip": dst, "dstport": dport, "action": "DROP", "protocol": row.get("Protocol", "")},
                             decoder="iptables", full_log=f"kernel: [UFW BLOCK] IN=eth0 SRC={src} DST={dst} DPT={dport}", location="/var/log/kern.log")
                em.alert(raw, "4101", 5, "Firewall drop event.", [], ["firewall", "firewall_drop"])
                if em.frequency((host, "fw:" + src), t, count=18, window_s=45):  # règle 4151 : 18 rejets en 45 s
                    attack_alerts.append(em.alert(raw, "4151", 10, "Multiple Firewall drop events from same source.", ["T1046"],
                                                  ["firewall", "multiple_drops"]))
            elif label.startswith("Web Attack"):
                kind = "XSS" if "XSS" in label else "Sql Injection" if "Sql" in label else "Brute Force"
                url = {"XSS": "/dvwa/vulnerabilities/xss_r/?name=<script>alert(1)</script>",
                       "Sql Injection": "/dvwa/vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit"}.get(kind, "/dvwa/login.php")
                raw = em.doc(t, host, {"srcip": src, "url": url, "id": "200" if kind != "Brute Force" else "302"}, decoder="web-accesslog",
                             full_log=f'{src} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {url} HTTP/1.1" 200 1532', location="/var/log/apache2/access.log")
                key_events.append(raw["_id"])
                if kind == "XSS":
                    attack_alerts.append(em.alert(raw, "31105", 6, "XSS (Cross Site Scripting) attempt.", ["T1059.007"], ["web", "accesslog", "attack"]))
                elif kind == "Sql Injection":
                    attack_alerts.append(em.alert(raw, "31103", 7, "SQL injection attempt.", ["T1190"], ["web", "accesslog", "attack", "sql_injection"]))
            else:
                em.doc(t, host, {"srcip": src, "dstip": dst, "dstport": dport, "label": label}, decoder="kernel",
                       full_log=f"flow {src} -> {dst}:{dport} {label}", location="netflow")
    em.logs.sort(key=lambda d: d["timestamp"])
    seed = max(attack_alerts, key=lambda a: a["rule"]["level"], default=None) or next((d for d in em.logs if d.get("rule")), None)
    all_labels = sorted({lab for v in labels.values() for lab in v})
    techniques = sorted({t for lab in all_labels for t in {"SSH-Patator": ["T1110.001"], "FTP-Patator": ["T1110.001"], "PortScan": ["T1046"],
                                                          "Web Attack - Sql Injection": ["T1190"], "Web Attack - XSS": ["T1059.007"],
                                                          "Web Attack - Brute Force": ["T1110"]}.get(lab, [])})
    return {
        "id": "CIC", "name": "CIC-IDS2017 — flux étiquetés", "dataset": "CIC-IDS2017 (Canadian Institute for Cybersecurity)",
        "description": "Flux réseau étiquetés convertis en événements Wazuh (sshd, vsftpd, pare-feu, journaux web).",
        "alert": seed, "logs": em.logs, "misp": {}, "threat_intel": {},
        "ground_truth": {"verdict": "true_positive" if labels else "false_positive", "techniques": techniques,
                         "acceptable_techniques": ["T1110", "T1021.004", "T1595"], "key_events": key_events[:2000],
                         "malicious_iocs": sorted(labels), "labels_by_source": {k: sorted(v) for k, v in labels.items()}},
        "stats": {"events": sum(1 for d in em.logs if not d.get("rule")), "alerts": sum(1 for d in em.logs if d.get("rule")),
                  "labels": all_labels},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Conversion de jeux d'évaluation (LANL, CIC-IDS2017) en scénarios Wazuh")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("lanl")
    p.add_argument("--auth", type=Path, required=True)
    p.add_argument("--redteam", type=Path)
    p.add_argument("--start", type=int, default=0)
    p.add_argument("--end", type=int, default=3600)
    p.add_argument("--computers", default="")
    p.add_argument("--max-events", type=int, default=200_000)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("cicids")
    p.add_argument("--csv", type=Path, action="append", required=True)
    p.add_argument("--max-rows", type=int, default=500_000)
    p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "lanl":
        sc = convert_lanl(args.auth, args.redteam, start=args.start, end=args.end, max_events=args.max_events,
                          computers={c for c in args.computers.split(",") if c} or None)
    else:
        sc = convert_cicids(args.csv, max_rows=args.max_rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(sc, ensure_ascii=False), encoding="utf-8")
    print(f"{args.out} : {sc['stats']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
