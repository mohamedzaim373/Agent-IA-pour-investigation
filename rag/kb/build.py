"""Construction du corpus normalisé : sources brutes -> documents -> knowledge/corpus/*.jsonl.gz.

    python -m rag.kb build            # toutes les sources disponibles dans knowledge/raw
    python -m rag.kb build --exclude elastic

Le corpus est déterministe (documents triés, gzip sans horodatage) : son empreinte change
seulement si une source change. Le manifeste décrit chaque source (révision, date, licence,
nombre de documents) et chaque collection.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from rag.kb import fetch as fetch_mod
from rag.kb.paths import CORPUS_DIR, LAB_RULES, PLAYBOOKS_DIR, RAW_DIR, TI_DIR
from rag.kb.schema import COLLECTIONS, KBDocument

SOURCE_LABELS = {"wazuh": "Wazuh", "mitre": "MITRE ATT&CK", "sigma": "Sigma", "elastic": "Elastic", "splunk": "Splunk",
                 "nist": "NIST", "playbooks": "Playbook"}


def _write_jsonl_gz(path: Path, rows: Iterable[dict[str, Any]]) -> str:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=9) as gz:
        for row in rows:
            gz.write((json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
    path.write_bytes(buf.getvalue())
    return hashlib.sha256(buf.getvalue()).hexdigest()


def build_corpus(raw_dir: Path = RAW_DIR, out_dir: Path = CORPUS_DIR, exclude: set[str] | None = None,
                 playbooks_dir: Path = PLAYBOOKS_DIR, log=print) -> dict[str, Any]:
    from rag.kb.sources import elastic, mitre, nist, playbooks, sigma, splunk, wazuh

    exclude = exclude or set()
    lock = fetch_mod.read_lock(raw_dir)
    docs: list[KBDocument] = []
    sources: dict[str, dict[str, Any]] = {}
    techniques: dict[str, Any] = {}

    def record(name: str, produced: list[KBDocument], version: str | None, extra: dict[str, Any] | None = None) -> None:
        info = lock.get(name, {})
        sources[name] = {"label": SOURCE_LABELS.get(name, name), "documents": len(produced), "version": version,
                         "commit": info.get("commit"), "date": info.get("date"), "url": info.get("url"),
                         "license": produced[0].license if produced else info.get("license"),
                         "collections": dict(Counter(d.collection for d in produced)),
                         "document_types": dict(Counter(d.document_type for d in produced)), **(extra or {})}
        docs.extend(produced)
        log(f"  {name:9s} {len(produced):6d} documents  ({version})")

    stix = raw_dir / "mitre" / "enterprise-attack.json"
    if "mitre" not in exclude and stix.exists():
        mdocs, meta = mitre.parse_bundle(json.loads(stix.read_text(encoding="utf-8")))
        techniques = meta["techniques"]
        record("mitre", mdocs, meta["version"])

    wz = raw_dir / "wazuh" / "ruleset"
    if "wazuh" not in exclude and wz.exists():
        ref = lock.get("wazuh", {}).get("ref", "main")
        version = ref.lstrip("v")
        wdocs = wazuh.build_documents([(wz / "rules", version)], wz / "decoders", ref=ref,
                                      updated_at=lock.get("wazuh", {}).get("date"), techniques=techniques,
                                      lab_rules=LAB_RULES)
        record("wazuh", wdocs, version, {"lab_rules": sum(1 for d in wdocs if d.version == "lab")})

    for name, module in (("sigma", sigma), ("elastic", elastic), ("splunk", splunk)):
        repo = raw_dir / name
        if name in exclude or not repo.exists():
            continue
        info = lock.get(name, {})
        ref = info.get("commit") or "main"
        produced = (module.build_documents(repo, ref=ref, updated_at=info.get("date")) if name == "sigma"
                    else module.build_documents(repo, ref=ref))
        record(name, produced, f"{info.get('ref', 'main')}@{(info.get('commit') or '')[:12]}")

    pdf = raw_dir / "nist" / "NIST.SP.800-61r3.pdf"
    if "nist" not in exclude and pdf.exists():
        record("nist", nist.build_documents(pdf), "SP 800-61r3")

    if "playbooks" not in exclude and playbooks_dir.exists():
        record("playbooks", playbooks.build_documents(playbooks_dir, updated_at=datetime.now(timezone.utc).date().isoformat()), "1.0")

    # Unicité des identifiants
    unique: dict[str, KBDocument] = {}
    for d in docs:
        unique.setdefault(d.doc_id, d)
    by_collection: dict[str, list[KBDocument]] = defaultdict(list)
    for d in unique.values():
        by_collection[d.collection].append(d)

    out_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, dict[str, Any]] = {}
    for collection in COLLECTIONS:
        rows = sorted(by_collection.get(collection, []), key=lambda d: d.doc_id)
        path = out_dir / f"{collection}.jsonl.gz"
        digest = _write_jsonl_gz(path, (d.to_dict() for d in rows))
        files[collection] = {"file": path.name, "documents": len(rows), "sha256": digest, "bytes": path.stat().st_size,
                             "sources": dict(Counter(d.source for d in rows)),
                             "document_types": dict(Counter(d.document_type for d in rows))}
    fingerprint = hashlib.sha256("".join(files[c]["sha256"] for c in COLLECTIONS).encode()).hexdigest()
    manifest = {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "fingerprint": fingerprint,
        "documents": sum(f["documents"] for f in files.values()),
        "collections": {c: {"description": COLLECTIONS[c], **files[c]} for c in COLLECTIONS},
        "sources": sources,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"  corpus : {manifest['documents']} documents, empreinte {fingerprint[:16]}")
    return manifest


def read_manifest(corpus_dir: Path = CORPUS_DIR) -> dict[str, Any]:
    path = corpus_dir / "manifest.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def iter_corpus(corpus_dir: Path = CORPUS_DIR, collections: Iterable[str] | None = None) -> Iterator[KBDocument]:
    for collection in collections or COLLECTIONS:
        path = corpus_dir / f"{collection}.jsonl.gz"
        if not path.exists():
            continue
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield KBDocument.from_dict(json.loads(line))


# --- TI structurée : instantanés KEV et NVD (pas d'embeddings : recherches exactes) ---

def _cvss(metrics: dict[str, Any]) -> dict[str, Any]:
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0] if entries else None)
        if primary:
            data = primary.get("cvssData", {})
            return {"version": version, "score": data.get("baseScore"), "vector": data.get("vectorString"),
                    "severity": data.get("baseSeverity") or primary.get("baseSeverity"), "source": primary.get("source")}
    return {}


def trim_nvd_record(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", item)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE-")})
    return {"id": cve.get("id"), "published": (cve.get("published") or "")[:10], "last_modified": (cve.get("lastModified") or "")[:10],
            "status": cve.get("vulnStatus"), "description": desc, "cvss": _cvss(cve.get("metrics", {})), "cwe": cwes,
            "references": [r.get("url") for r in cve.get("references", [])[:6]],
            "kev": {k: cve.get(k) for k in ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName") if cve.get(k)}}


def build_ti_snapshot(raw_dir: Path = RAW_DIR, out_dir: Path = TI_DIR, log=print) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {}
    kev_path = raw_dir / "ti" / "kev.json"
    if kev_path.exists():
        kev = json.loads(kev_path.read_text(encoding="utf-8"))
        rows = sorted(kev.get("vulnerabilities", []), key=lambda v: v.get("cveID", ""))
        _write_jsonl_gz(out_dir / "kev.jsonl.gz", rows)
        result["kev"] = {"catalog_version": kev.get("catalogVersion"), "date_released": kev.get("dateReleased"),
                         "count": len(rows), "license": "CC0-1.0", "source": fetch_mod.SOURCES["kev"].url}
        log(f"  KEV      {len(rows)} vulnérabilités (catalogue {kev.get('catalogVersion')})")
    nvd_path = raw_dir / "ti" / "nvd_kev.json"
    if nvd_path.exists():
        nvd = json.loads(nvd_path.read_text(encoding="utf-8"))
        rows = sorted((trim_nvd_record(v) for v in nvd.get("vulnerabilities", [])), key=lambda r: r["id"] or "")
        _write_jsonl_gz(out_dir / "nvd.jsonl.gz", rows)
        result["nvd"] = {"count": len(rows), "scope": "CVE du catalogue KEV (hasKev)",
                         "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
                         "fetched": fetch_mod.read_lock(raw_dir).get("nvd_kev", {}).get("date")}
        log(f"  NVD      {len(rows)} fiches CVE")
    result["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    (out_dir / "manifest.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result
