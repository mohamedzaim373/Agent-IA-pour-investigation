"""Base de connaissances : ingestion, normalisation, index Qdrant hybride, récupération guidée par l'alerte."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from rag.kb.build import iter_corpus, read_manifest
from rag.kb.encoders import BM25SparseEncoder, LSAEncoder
from rag.kb.engine import KBConfig, KnowledgeBase
from rag.kb.index import KBIndex
from rag.kb.schema import COLLECTIONS, KBDocument, expand_techniques
from rag.kb.sources import elastic, sigma, wazuh
from rag.kb.text import chunk_by_tokens, estimate_tokens, tokenize

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ parsing et normalisation
def test_wazuh_parser_preserves_rule_xml_and_structure():
    rules = {r["id"]: r for r in wazuh.parse_rules_file(ROOT / "lab" / "wazuh" / "local_rules.xml")}
    r = rules["100242"]
    assert r["if_sid"] == ["80792"] and r["mitre"] == ["T1068"] and r["level"] == 12
    assert r["xml"].startswith('<rule id="100242" level="12">') and r["xml"].rstrip().endswith("</rule>")
    assert {"type": "field", "name": "audit.exe", "value": "/pkexec$"} in r["conditions"]


def test_wazuh_parser_tolerates_wazuh_syntax():
    text = """<!-- règles -- avec double tiret -->
<group name="test,">
  <rule id="999001" level="10" frequency="8" timeframe="120">
    <if_matched_sid>5710</if_matched_sid>
    <same_source_ip />
    <regex type="pcre2">\\<\\w+.*\\>&amp;x</regex>
    <match>a & b</match>
    <description>Test</description>
    <group>authentication_failures,pci_dss_10.2.4,</group>
  </rule>
</group>"""
    path = ROOT / "tests" / "fixtures"
    r = wazuh.parse_rules_file(path / "x.xml", text)[0]
    assert r["attributes"]["frequency"] == "8" and r["same"] == ["same_source_ip"]
    assert r["groups"] == ["test", "authentication_failures"] and r["compliance"] == ["pci_dss_10.2.4"]


def test_corpus_manifest_covers_all_sources_with_licenses():
    m = read_manifest()
    assert set(m["collections"]) == set(COLLECTIONS) and m["documents"] > 15000
    assert {"wazuh", "mitre", "sigma", "elastic", "splunk", "nist", "playbooks"} <= set(m["sources"])
    for name, src in m["sources"].items():
        assert src["documents"] > 0 and src["license"], name
    assert m["sources"]["wazuh"]["version"] == "4.14.9" and m["sources"]["wazuh"]["lab_rules"] == 7


def test_documents_carry_the_metadata_schema():
    by_type: dict[str, KBDocument] = {}
    for d in iter_corpus(collections=["wazuh_rules", "incident_response"]):
        by_type.setdefault(f"{d.source}:{d.document_type}", d)
    rule = next(d for d in iter_corpus(collections=["wazuh_rules"]) if d.rule_id == "5712")
    assert rule.mitre_ids == ["T1110"] and rule.severity == "medium" and rule.level == 10
    assert rule.extra["frequency"] == 8 and rule.extra["timeframe"] == 120 and rule.extra["if_matched_sid"] == ["5710"]
    assert rule.source_url.startswith("https://github.com/wazuh/wazuh/blob/v4.14.9/ruleset/rules/")
    assert rule.content.startswith('<rule id="5712"') and rule.version == "4.14.9" and rule.updated_at
    assert {"Wazuh:detection_rule", "Wazuh:decoder", "NIST:guidance", "Playbook:procedure"} <= set(by_type)


def test_nist_is_chunked_by_section_and_csf_element():
    nist = [d for d in iter_corpus(collections=["incident_response"]) if d.source == "NIST"]
    assert len(nist) >= 25
    assert all(estimate_tokens(d.text) <= 950 for d in nist)
    assert sum(1 for d in nist if estimate_tokens(d.text) >= 400) >= len(nist) // 2
    mitigation = [d for d in nist if any(c.startswith("RS.MI") for c in d.extra.get("csf_elements", []))]
    assert mitigation and "eradicat" in mitigation[0].text.lower()


def test_sigma_and_elastic_parsers(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "r.yml").write_text("""title: Test SSH
id: 11111111-2222-3333-4444-555555555555
status: test
description: Brute force
tags: [attack.credential-access, attack.t1110.001]
logsource: {product: linux, service: sshd}
detection:
  keywords: ['Failed password']
  condition: keywords
falsepositives: [Admin typo]
level: medium
""")
    (tmp_path / "rules" / "old.yml").write_text("title: Old\nstatus: deprecated\ndetection: {k: [x], condition: k}\nlogsource: {product: linux}\n")
    docs = sigma.build_documents(tmp_path, ref="abc", updated_at=None)
    assert len(docs) == 1 and docs[0].mitre_ids == ["T1110.001", "T1110"] and docs[0].platforms == ["Linux"]
    assert docs[0].extra["falsepositives"] == ["Admin typo"] and "keywords=Failed password" in docs[0].text

    (tmp_path / "rules" / "linux").mkdir()
    (tmp_path / "rules" / "linux" / "e.toml").write_text('''[metadata]
maturity = "production"
updated_date = "2026/01/02"
[rule]
name = "SSH brute"
description = "Many failures"
rule_id = "abc-1"
severity = "medium"
risk_score = 47
tags = ["OS: Linux"]
type = "eql"
language = "eql"
query = "authentication where event.outcome == \\"failure\\""
note = """## Triage and analysis\\n### Possible investigation steps\\n- Check the source IP address and the targeted accounts.\\n"""
[[rule.threat]]
framework = "MITRE ATT&CK"
[rule.threat.tactic]
name = "Credential Access"
[[rule.threat.technique]]
id = "T1110"
''')
    edocs = elastic.build_documents(tmp_path, ref="main")
    assert len(edocs) == 1 and edocs[0].mitre_ids == ["T1110"] and edocs[0].platforms == ["Linux"]
    assert "Check the source IP" in edocs[0].extra["investigation_steps"] and edocs[0].level == 47


def test_tokenizer_keeps_security_identifiers():
    toks = tokenize("powershell.exe -enc T1059.001 CVE-2021-4034 from 192.168.1.10 rule 5712 Net.WebClient")
    for t in ("powershell.exe", "powershell", "-enc", "enc", "t1059.001", "t1059", "cve-2021-4034", "192.168.1.10", "5712",
              "net.webclient"):
        assert t in toks, t


def test_chunking_and_technique_expansion():
    chunks = chunk_by_tokens(["word " * 300, "word " * 300, "word " * 300], 500, 800)
    assert [round(estimate_tokens(c), -2) for c in chunks] == [800, 400]
    # un reliquat très court est rattaché au fragment précédent (au plus 1,25 × le maximum)
    merged = chunk_by_tokens(["word " * 300, "word " * 300, "word " * 100], 500, 800)
    assert len(merged) == 1 and estimate_tokens(merged[0]) <= 1000
    assert len(chunk_by_tokens(["Sentence one is here. " * 200], 500, 800)) >= 2  # paragraphe trop long : coupé aux phrases
    assert expand_techniques(["t1110.001", "T1059"]) == ["T1110.001", "T1110", "T1059"]


def test_bm25_sparse_vectors():
    enc = BM25SparseEncoder().fit(["sshd brute force", "powershell encoded command line"])
    idx, val = enc.encode_document("sshd sshd brute")
    assert len(idx) == 2 and all(v > 0 for v in val) and idx == sorted(idx)
    qi, qv = enc.encode_query("sshd brute force")
    assert len(qi) == 3 and set(qv) == {1.0}


# ------------------------------------------------------------------ index Qdrant en mémoire (corpus réduit)
KEEP_TECH = ("T1110", "T1078", "T1003", "T1059", "T1105", "T1053", "T1068", "T1547", "T1021")


def _mini_docs() -> dict[str, list[KBDocument]]:
    out: dict[str, list[KBDocument]] = {c: [] for c in COLLECTIONS}
    for d in iter_corpus():
        keep = False
        if d.collection == "wazuh_rules":
            keep = d.extra.get("file") in {"0095-sshd_rules.xml", "0085-pam_rules.xml", "0365-auditd_rules.xml", "local_rules.xml",
                                           "0020-syslog_rules.xml"} or d.doc_id in {"wazuh:decoder:sshd", "wazuh:rule:92900"}
        elif d.collection == "mitre_attack":
            keep = d.document_type == "technique" and any(t.startswith(KEEP_TECH) for t in d.mitre_ids)
        elif d.collection == "incident_response":
            keep = True
        else:
            keep = any(t in {"T1110", "T1110.001", "T1003.001", "T1059.001", "T1105", "T1053.003", "T1547.001"} for t in d.mitre_ids) \
                and len(out[d.collection]) < 400
        if keep:
            out[d.collection].append(d)
    return out


@pytest.fixture(scope="session")
def mini_kb(tmp_path_factory):
    docs = _mini_docs()
    corpus = tmp_path_factory.mktemp("corpus")
    for c, ds in docs.items():
        with gzip.open(corpus / f"{c}.jsonl.gz", "wt", encoding="utf-8") as fh:
            for d in ds:
                fh.write(json.dumps(d.to_dict()) + "\n")
    (corpus / "manifest.json").write_text(json.dumps({"fingerprint": "mini", "collections": {c: {"documents": len(v)} for c, v in docs.items()},
                                                      "sources": {}}))
    kb = KnowledgeBase(KBConfig(qdrant_path=":memory:", embedding_model="lsa", reranker_model="lexical", corpus_dir=corpus))
    meta = kb.build_index()
    assert meta["encoder"].startswith("tfidf-lsa") and kb.state["status"] == "ready"
    return kb


def test_hybrid_search_combines_exact_and_semantic(mini_kb):
    top = mini_kb.search("5712", collections=["wazuh_rules"], limit=3)
    assert top.hits[0].doc["rule_id"] == "5712" and "5712" in str(top.trace.get("exact_ids"))
    tech = mini_kb.search("T1003.001", collections=["mitre_attack"], limit=3)
    assert tech.hits[0].doc["doc_id"] == "mitre:technique:T1003.001"
    sem = mini_kb.search("attempt to login using a non-existent user", collections=["wazuh_rules"], limit=5)
    assert "5710" in [h.doc.get("rule_id") for h in sem.hits]
    assert all(h.dense_rank or h.sparse_rank for h in sem.hits) and sem.trace["reranker"] == "lexical"


def test_metadata_filters_and_modes(mini_kb):
    res = mini_kb.search("brute force password guessing", collections=["sigma_rules", "detection_guides"],
                         filters={"mitre_ids": ["T1110"]}, limit=8)
    assert res.hits and all("T1110" in h.doc["mitre_ids"] for h in res.hits)
    pb = mini_kb.search("containment block source ip", collections=["incident_response"], filters={"source": "Playbook"}, limit=5)
    assert pb.hits and all(h.doc["source"] == "Playbook" for h in pb.hits)
    sparse = mini_kb.search("sshd authentication success", collections=["wazuh_rules"], mode="sparse", rerank=False, limit=5)
    assert sparse.hits and all(h.dense_rank is None and h.sparse_rank for h in sparse.hits)
    dense = mini_kb.search("sshd authentication success", collections=["wazuh_rules"], mode="dense", rerank=False, limit=5)
    assert dense.hits and all(h.sparse_rank is None and h.dense_rank for h in dense.hits)


def test_alert_context_follows_the_retrieval_strategy(mini_kb, scenarios):
    alert = scenarios["S6"]["alert"]
    ctx = mini_kb.alert_context(alert)
    assert ctx["rule"]["rule_id"] == "5763" and ctx["rule"]["frequency"] == 8
    assert "5760" in [p["rule_id"] for p in ctx["rule"]["parents"]] and ctx["rule"]["decoder"]["doc_id"] == "wazuh:decoder:sshd"
    assert [t["id"] for t in ctx["techniques"]] == ["T1110"] and ctx["techniques"][0]["origin"] == "alerte"
    assert any(h["source"] == "Playbook" and h.get("playbook") == "ssh-brute-force" for h in ctx["procedures"])
    steps = [t["step"] for t in ctx["trace"]]
    assert steps[:2] == ["wazuh_rule_lookup", "mitre_mapping"] and "hybrid_search:sigma" in steps
    assert ctx["references"][0]["role"] == "règle déclenchée"


def test_incremental_sync_reembeds_only_changed_documents(mini_kb):
    from qdrant_client import QdrantClient

    docs = [d for d in iter_corpus(mini_kb.config.corpus_dir, ["incident_response"])]
    index = KBIndex(QdrantClient(location=":memory:"))
    enc = LSAEncoder(32).fit([d.text for d in docs])
    index.index_collection("incident_response", docs, enc)
    changed = docs[0].to_dict() | {"text": docs[0].text + " additional sentence"}
    new_docs = [KBDocument.from_dict(changed)] + docs[1:-1]
    st = index.sync_collection("incident_response", new_docs, enc)
    assert st["reembedded"] == 1 and st["removed"] == 1 and st["unchanged"] == len(docs) - 2
    assert index.client.count("incident_response").count == len(docs) - 1


def test_lexical_fallback_without_index(tmp_path):
    kb = KnowledgeBase(KBConfig(qdrant_path=":memory:", embedding_model="lsa", reranker_model="lexical"))
    assert kb.state["status"] == "missing"
    res = kb.search("sshd brute force non existent user", collections=["wazuh_rules"], limit=5)
    assert res.trace["mode"] == "lexical-fallback" and res.hits
    assert kb.wazuh_rule("5712")["rule"]["rule_id"] == "5712"


def test_relevance_annotation_helper():
    from evaluation.retrieval_eval import QUERIES, relevant

    assert len(QUERIES) >= 30
    assert relevant({"rule_ids": ["5712"]}, {"rule_id": "5712", "source": "Wazuh"})
    assert relevant({"mitre": ["T1685"], "title": "(?i)defender"}, {"mitre_ids": ["T1685"], "title": "Windows Defender disabled"})
    assert not relevant({"doc_ids": ["mitre:technique:T1003.001"]}, {"doc_id": "mitre:software:S0002"})
