"""Collecte des sources de la base de connaissances et de la TI structurée.

Les dépôts de règles sont récupérés par clonage partiel (`git sparse-checkout`) : seuls les
répertoires utiles sont téléchargés. Chaque source est enregistrée dans `sources.lock.json`
(révision, date, licence, empreinte) pour rendre la construction du corpus reproductible.

    python -m rag.kb fetch                 # toutes les sources
    python -m rag.kb fetch --only wazuh,sigma --force
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from rag.kb.paths import RAW_DIR


@dataclass(frozen=True)
class GitSource:
    name: str
    url: str
    paths: tuple[str, ...]
    license: str
    ref: str | None = None  # None : branche par défaut
    description: str = ""


@dataclass(frozen=True)
class HttpSource:
    name: str
    url: str
    filename: str
    license: str
    description: str = ""
    headers: dict[str, str] = field(default_factory=dict)


SOURCES: dict[str, GitSource | HttpSource] = {s.name: s for s in [
    GitSource("wazuh", "https://github.com/wazuh/wazuh.git", ("ruleset/rules", "ruleset/decoders", "LICENSE"),
              "GPL-2.0", ref=os.getenv("KB_WAZUH_REF", "v4.14.9"), description="Règles et décodeurs Wazuh (XML)"),
    GitSource("sigma", "https://github.com/SigmaHQ/sigma.git",
              ("rules", "rules-emerging-threats", "rules-threat-hunting", "LICENSE"), "DRL-1.1",
              description="Règles Sigma (YAML)"),
    GitSource("elastic", "https://github.com/elastic/detection-rules.git", ("rules", "LICENSE.txt"), "Elastic-2.0",
              description="Elastic Detection Rules (TOML, guides d'investigation)"),
    GitSource("splunk", "https://github.com/splunk/security_content.git", ("detections", "stories", "LICENSE"),
              "Apache-2.0", ref="develop", description="Splunk Security Content (détections, analytic stories)"),
    HttpSource("mitre", "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
               "mitre/enterprise-attack.json", "MITRE ATT&CK Terms of Use", "MITRE ATT&CK Enterprise STIX 2.1"),
    HttpSource("nist", "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf",
               "nist/NIST.SP.800-61r3.pdf", "Public domain (U.S. Government work)", "NIST SP 800-61 Rev. 3"),
    HttpSource("kev", "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
               "ti/kev.json", "CC0-1.0", "CISA Known Exploited Vulnerabilities (miroir GitHub officiel)"),
    HttpSource("nvd_kev", "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev", "ti/nvd_kev.json",
               "NVD terms of use (public domain data)", "NVD API 2.0 : CVE du catalogue KEV (CVSS, CWE)"),
]}


def _run(cmd: list[str], cwd: Path | None = None) -> str:
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True, timeout=900).stdout.strip()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch_git(src: GitSource, raw_dir: Path, force: bool = False) -> dict[str, Any]:
    dest = raw_dir / src.name
    if dest.exists() and force:
        shutil.rmtree(dest)
    if not dest.exists():
        cmd = ["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse"]
        if src.ref:
            cmd += ["--branch", src.ref]
        _run(cmd + [src.url, str(dest)])
        _run(["git", "sparse-checkout", "set", "--no-cone", *src.paths], cwd=dest)
    return {"type": "git", "url": src.url, "ref": src.ref or "default", "commit": _run(["git", "rev-parse", "HEAD"], cwd=dest),
            "date": _run(["git", "log", "-1", "--format=%cs"], cwd=dest), "license": src.license,
            "paths": list(src.paths), "description": src.description}


def _nvd_headers() -> dict[str, str]:
    key = os.getenv("NVD_API_KEY")
    return {"apiKey": key} if key else {}


def fetch_nvd_kev(dest: Path, timeout: float = 180) -> dict[str, Any]:
    """CVE du catalogue KEV avec leur CVSS (paramètre hasKev de l'API NVD 2.0), par pages de 2 000."""
    vulns: list[dict[str, Any]] = []
    start, total = 0, None
    while total is None or start < total:
        resp = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                            params={"hasKev": "", "resultsPerPage": 2000, "startIndex": start},
                            headers=_nvd_headers(), timeout=timeout)
        resp.raise_for_status()
        page = resp.json()
        total = page.get("totalResults", 0)
        vulns.extend(page.get("vulnerabilities", []))
        start += page.get("resultsPerPage", 2000) or 2000
        if start < total:
            time.sleep(6 if not _nvd_headers() else 1)  # limite publique : 5 requêtes / 30 s
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps({"totalResults": total, "vulnerabilities": vulns}), encoding="utf-8")
    return {"records": len(vulns)}


def fetch_http(src: HttpSource, raw_dir: Path, force: bool = False) -> dict[str, Any]:
    dest = raw_dir / src.filename
    extra: dict[str, Any] = {}
    if force or not dest.exists():
        if src.name == "nvd_kev":
            extra = fetch_nvd_kev(dest)
        else:
            resp = requests.get(src.url, headers=src.headers, timeout=300)
            resp.raise_for_status()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(resp.content)
    return {"type": "http", "url": src.url, "file": src.filename, "sha256": _sha256(dest), "bytes": dest.stat().st_size,
            "date": datetime.fromtimestamp(dest.stat().st_mtime, timezone.utc).date().isoformat(),
            "license": src.license, "description": src.description, **extra}


def read_lock(raw_dir: Path = RAW_DIR) -> dict[str, Any]:
    path = raw_dir / "sources.lock.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def fetch(only: list[str] | None = None, raw_dir: Path = RAW_DIR, force: bool = False, log=print) -> dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    lock = read_lock(raw_dir)
    for name, src in SOURCES.items():
        if only and name not in only:
            continue
        try:
            info = fetch_git(src, raw_dir, force) if isinstance(src, GitSource) else fetch_http(src, raw_dir, force)
            info["fetched_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            lock[name] = info
            log(f"  {name:8s} {info.get('commit', info.get('sha256', ''))[:12]}  {info.get('date', '')}")
        except (subprocess.SubprocessError, requests.RequestException, OSError) as exc:
            log(f"  {name:8s} ÉCHEC : {exc}")
            lock.setdefault(name, {})["error"] = str(exc)[:300]
    (raw_dir / "sources.lock.json").write_text(json.dumps(lock, indent=2, ensure_ascii=False), encoding="utf-8")
    return lock
