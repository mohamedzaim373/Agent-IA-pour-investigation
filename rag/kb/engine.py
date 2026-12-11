"""Moteur de recherche hybride de la base de connaissances et récupération guidée par l'alerte.

Recherche (par collection) :
    requête ─┬─ dense  (BGE, cosinus)  ─┐
             └─ creux  (BM25, IDF Qdrant)┴─ fusion RRF (k = 60) ─ filtres de métadonnées ─ reranker ─ résultats

Récupération pour une alerte Wazuh (`alert_context`) :
    1. règle Wazuh exacte (rule.id), ses règles parentes (if_sid / if_matched_sid) et son décodeur ;
    2. techniques ATT&CK de l'alerte et de la règle -> fiches techniques exactes ;
    3. recherche hybride des détections équivalentes (Sigma, Elastic, Splunk) filtrée par technique ;
    4. procédures de réponse et sections NIST pertinentes ;
    5. techniques voisines proposées par la recherche sémantique (non rattachées par la règle) ;
    6. reranking de chaque liste, références citables [KB:doc_id] et trace des étapes.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from rag.kb.build import iter_corpus, read_manifest
from rag.kb.encoders import BM25SparseEncoder, DenseEncoder, LSAEncoder, load_dense_encoder
from rag.kb.index import KBIndex, build_filter, make_client
from rag.kb.paths import CORPUS_DIR
from rag.kb.rerank import LexicalReranker, Reranker, exact_signals, load_reranker
from rag.kb.schema import COLLECTIONS, expand_techniques, normalize_technique
from rag.kb.text import one_line

log = logging.getLogger("rag.kb")

RRF_K = 60
LINUX_DECODERS = {"sshd", "pam", "sudo", "su", "auditd", "syslog", "unix_chkpwd", "systemd", "kernel", "cron", "dpkg", "yum"}


@dataclass
class KBConfig:
    qdrant_path: str = "data/qdrant"
    qdrant_url: str | None = None
    qdrant_api_key: str | None = None
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    reranker_model: str = "Xenova/ms-marco-MiniLM-L-6-v2"
    models_dir: str = "data/models"
    corpus_dir: Path = CORPUS_DIR
    collections: tuple[str, ...] = tuple(COLLECTIONS)

    @classmethod
    def from_settings(cls, s: Any) -> "KBConfig":
        return cls(qdrant_path=getattr(s, "kb_qdrant_path", cls.qdrant_path), qdrant_url=getattr(s, "kb_qdrant_url", None),
                   qdrant_api_key=getattr(s, "kb_qdrant_api_key", None),
                   embedding_model=getattr(s, "kb_embedding_model", cls.embedding_model),
                   reranker_model=getattr(s, "kb_reranker_model", cls.reranker_model),
                   models_dir=getattr(s, "kb_models_dir", cls.models_dir),
                   corpus_dir=Path(getattr(s, "kb_corpus_dir", None) or CORPUS_DIR))


@dataclass
class Hit:
    doc: dict[str, Any]
    score: float
    rrf: float = 0.0
    dense_rank: int | None = None
    sparse_rank: int | None = None
    rerank: float | None = None
    collection: str = ""

    def summary(self, snippet_chars: int = 320) -> dict[str, Any]:
        d = self.doc
        return {
            "doc_id": d.get("doc_id"), "collection": self.collection or d.get("collection"), "source": d.get("source"),
            "document_type": d.get("document_type"), "title": d.get("title"), "rule_id": d.get("rule_id"),
            "mitre_ids": d.get("mitre_ids", []), "tactics": d.get("tactics", []), "severity": d.get("severity"),
            "level": d.get("level"), "platforms": d.get("platforms", []), "source_url": d.get("source_url"),
            "license": d.get("license"), "version": d.get("version"),
            "snippet": one_line(d.get("text", "").split("\n", 1)[-1], snippet_chars),
            "score": round(self.score, 4), "rrf": round(self.rrf, 5), "dense_rank": self.dense_rank,
            "sparse_rank": self.sparse_rank, "rerank": None if self.rerank is None else round(self.rerank, 4),
        }


@dataclass
class SearchResult:
    hits: list[Hit]
    trace: dict[str, Any] = field(default_factory=dict)


class KnowledgeBase:
    def __init__(self, config: KBConfig | None = None, *, client: Any = None):
        self.config = config or KBConfig()
        storage = None if (self.config.qdrant_url or self.config.qdrant_path in (None, "", ":memory:")) else Path(self.config.qdrant_path)
        self.index = KBIndex(client or make_client(self.config.qdrant_path, self.config.qdrant_url, self.config.qdrant_api_key),
                             storage_dir=storage)
        self._dense: DenseEncoder | None = None
        self._reranker: Reranker | None = None
        self._sparse = BM25SparseEncoder()
        self._load_lock = threading.Lock()
        self.state: dict[str, Any] = {"status": "unknown", "progress": {}, "error": None, "messages": []}
        self._corpus: dict[str, dict[str, dict[str, Any]]] = {}
        self._lexical: dict[str, Any] = {}
        self._refresh_state()

    # --- état et modèles ---
    @property
    def lsa_path(self) -> Path | None:
        return (Path(self.config.qdrant_path) / "lsa_encoder.pkl") if self.index.storage_dir else None

    on_change = None  # rappel du service (temps réel) : appelé quand l'état de l'index change

    def _changed(self, force: bool = True) -> None:
        cb = self.on_change
        if cb is None:
            return
        now = time.monotonic()
        if not force and now - getattr(self, "_last_change", 0.0) < 1.0:  # progression : au plus 1 par seconde
            return
        self._last_change = now
        try:
            cb()
        except Exception:  # pragma: no cover
            pass

    def _note(self, message: str) -> None:
        log.warning(message)
        self.state["messages"] = (self.state.get("messages", []) + [message])[-10:]
        self._changed()

    def _refresh_state(self) -> None:
        meta = self.index.read_meta()
        manifest = read_manifest(self.config.corpus_dir)
        self.state["index"] = meta
        if self.state.get("status") == "indexing":
            return
        if not meta:
            self.state["status"] = "missing"
        elif manifest and meta.get("fingerprint") != manifest.get("fingerprint"):
            self.state["status"] = "outdated"
        else:
            self.state["status"] = "ready"

    @property
    def ready(self) -> bool:
        return self.state.get("status") in {"ready", "outdated"}

    def dense_encoder(self) -> DenseEncoder | None:
        with self._load_lock:
            if self._dense is None:
                meta = self.state.get("index") or {}
                wanted = self.config.embedding_model
                if meta.get("encoder", "").startswith("tfidf-lsa"):
                    wanted = "lsa"
                self._dense = load_dense_encoder(wanted, self.config.models_dir, self.lsa_path, log=self._note)
            return self._dense

    def reranker(self) -> Reranker:
        with self._load_lock:
            if self._reranker is None:
                self._reranker = load_reranker(self.config.reranker_model, self.config.models_dir, log=self._note)
            return self._reranker

    # --- construction de l'index ---
    def build_index(self, collections: Iterable[str] | None = None, progress=None, incremental: bool = True) -> dict[str, Any]:
        manifest = read_manifest(self.config.corpus_dir)
        names = [c for c in (collections or self.config.collections) if c in COLLECTIONS]
        self.state.update(status="indexing", progress={}, error=None)
        self._changed()
        try:
            docs = {c: list(iter_corpus(self.config.corpus_dir, [c])) for c in names}
            dense = None if self.config.embedding_model.lower() in {"lsa", "tfidf"} else \
                load_dense_encoder(self.config.embedding_model, self.config.models_dir, log=self._note)
            if dense is None:
                dense = LSAEncoder().fit([d.text for ds in docs.values() for d in ds])
            self._dense = dense

            def on_progress(name: str, done: int, total: int) -> None:
                self.state["progress"][name] = {"done": done, "total": total}
                self._changed(force=done >= total)
                if progress:
                    progress(name, done, total)

            meta = self.index.build(docs, dense, fingerprint=manifest.get("fingerprint", ""), progress=on_progress,
                                    lsa_path=self.lsa_path, incremental=incremental)
            self.state.update(status="ready", index=meta)
            self._changed()
            return meta
        except Exception as exc:
            self.state.update(status="error", error=f"{type(exc).__name__}: {exc}")
            self._changed()
            raise

    def ensure_index(self, background: bool = True) -> threading.Thread | None:
        """Construit l'index s'il manque ou si le corpus a changé (en tâche de fond pour le service)."""
        self._refresh_state()
        if self.state["status"] in {"ready", "indexing"}:
            return None
        if not read_manifest(self.config.corpus_dir):
            self.state["status"] = "no_corpus"
            return None

        def run() -> None:
            try:
                self.build_index()
            except Exception:
                log.exception("échec de l'indexation de la base de connaissances")

        if not background:
            run()
            return None
        thread = threading.Thread(target=run, name="kb-index", daemon=True)
        thread.start()
        return thread

    # --- corpus en mémoire : accès exacts et recherche lexicale de secours (index absent ou en construction) ---
    def corpus_docs(self, collection: str) -> dict[str, dict[str, Any]]:
        if collection not in self._corpus:
            with self._load_lock:
                if collection not in self._corpus:
                    self._corpus[collection] = {d.doc_id: d.to_dict() | {"mitre_ids": d.mitre_ids}
                                                for d in iter_corpus(self.config.corpus_dir, [collection])}
        return self._corpus[collection]

    def _retrieve(self, collection: str, doc_ids: list[str]) -> list[dict[str, Any]]:
        if self.ready:
            return self.index.retrieve(collection, doc_ids)
        docs = self.corpus_docs(collection)
        return [docs[d] for d in doc_ids if d in docs]

    def _lexical_index(self, collection: str) -> dict[str, Any]:
        if collection not in self._lexical:
            from collections import Counter, defaultdict
            import math

            from rag.kb.text import tokenize

            docs = list(self.corpus_docs(collection).values())
            postings: dict[str, list[tuple[int, int]]] = defaultdict(list)
            lengths = []
            for i, d in enumerate(docs):
                toks = tokenize(d.get("text", ""))
                lengths.append(len(toks))
                for tok, tf in Counter(toks).items():
                    postings[tok].append((i, tf))
            n = max(1, len(docs))
            idf = {t: math.log(1 + (n - len(p) + 0.5) / (len(p) + 0.5)) for t, p in postings.items()}
            self._lexical[collection] = {"docs": docs, "postings": postings, "idf": idf, "lengths": lengths,
                                         "avgdl": (sum(lengths) / n) if lengths else 1.0}
        return self._lexical[collection]

    @staticmethod
    def _matches(doc: dict[str, Any], filters: dict[str, Any] | None) -> bool:
        for key, value in (filters or {}).items():
            if value in (None, "", [], ()):
                continue
            if key == "min_level":
                if (doc.get("level") or 0) < int(value):
                    return False
                continue
            have = doc.get(key)
            have_set = set(map(str, have)) if isinstance(have, list) else {str(have)} if have is not None else set()
            want = set(map(str, value)) if isinstance(value, (list, tuple, set)) else {str(value)}
            if not have_set & want:
                return False
        return True

    def _lexical_search(self, query: str, names: list[str], filters: dict[str, Any] | None, candidates: int) -> list[Hit]:
        from rag.kb.text import tokenize

        hits: list[Hit] = []
        q = list(dict.fromkeys(tokenize(query)))
        for name in names:
            idx = self._lexical_index(name)
            scores: dict[int, float] = {}
            for tok in q:
                for i, tf in idx["postings"].get(tok, []):
                    dl = idx["lengths"][i]
                    scores[i] = scores.get(i, 0.0) + idx["idf"][tok] * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * dl / idx["avgdl"]))
            ranked = sorted(scores.items(), key=lambda x: -x[1])
            rank = 0
            for i, _sc in ranked:
                doc = idx["docs"][i]
                if not self._matches(doc, filters):
                    continue
                rank += 1
                hits.append(Hit(doc=doc, score=0.0, rrf=1.0 / (RRF_K + rank), sparse_rank=rank, collection=name))
                if rank >= candidates:
                    break
        return hits

    # --- recherche ---
    def search(self, query: str, *, collections: Iterable[str] | None = None, filters: dict[str, Any] | None = None,
               limit: int = 8, candidates: int = 40, mode: str = "hybrid", rerank: bool = True,
               prefer_platform: str | None = None) -> SearchResult:
        t0 = time.time()
        names = [c for c in (collections or self.config.collections) if c in COLLECTIONS]
        flt = build_filter(filters)
        trace: dict[str, Any] = {"query": query, "collections": names, "filters": filters or {}, "mode": mode}
        if not query.strip():
            trace["error"] = "requête vide"
            return SearchResult([], trace)
        if not self.ready:
            # Index Qdrant absent ou en construction : BM25 en mémoire sur le corpus normalisé (mode dégradé)
            trace["mode"] = "lexical-fallback"
            trace["index_status"] = self.state.get("status")
            lex = {h.doc["doc_id"]: h for h in self._lexical_search(query, names, filters, candidates)}
            for name, doc in self._exact_candidates(query, names, filters):
                lex.setdefault(doc["doc_id"], Hit(doc=doc, score=0.0, collection=name)).rrf += 1.0 / (RRF_K + 1)
            hits = sorted(lex.values(), key=lambda h: -h.rrf)[: max(limit * 4, 20)]
            return self._finish(query, hits, limit, rerank, trace, t0, prefer_platform)
        dense = self.dense_encoder() if mode in {"hybrid", "dense"} else None
        qvec = dense.encode_query(query).tolist() if dense is not None else None
        sidx, sval = self._sparse.encode_query(query) if mode in {"hybrid", "sparse"} else ([], [])
        fused: dict[str, Hit] = {}
        per_collection: dict[str, dict[str, int]] = {}
        for name in names:
            if not self.index.client.collection_exists(name):
                continue
            dense_pts = self.index.dense_search(name, qvec, candidates, flt) if qvec is not None else []
            sparse_pts = self.index.sparse_search(name, sidx, sval, candidates, flt) if sidx else []
            per_collection[name] = {"dense": len(dense_pts), "sparse": len(sparse_pts)}
            for rank, p in enumerate(dense_pts, 1):
                h = fused.setdefault(p.payload["doc_id"], Hit(doc=dict(p.payload), score=0.0, collection=name))
                h.dense_rank = rank
                h.rrf += 1.0 / (RRF_K + rank)
            for rank, p in enumerate(sparse_pts, 1):
                h = fused.setdefault(p.payload["doc_id"], Hit(doc=dict(p.payload), score=0.0, collection=name))
                h.sparse_rank = rank
                h.rrf += 1.0 / (RRF_K + rank)
        exact = self._exact_candidates(query, names, filters) if mode != "dense" else []
        for name, doc in exact:
            h = fused.setdefault(doc["doc_id"], Hit(doc=doc, score=0.0, collection=name))
            h.rrf += 1.0 / (RRF_K + 1)
        if exact:
            trace["exact_ids"] = [d["doc_id"] for _, d in exact]
        hits = sorted(fused.values(), key=lambda h: -h.rrf)[: max(limit * 4, 20)]
        trace["candidates"] = per_collection
        trace["dense_encoder"] = getattr(dense, "name", None)
        return self._finish(query, hits, limit, rerank, trace, t0, prefer_platform)

    _ID_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
    _ID_RULE = re.compile(r"\b\d{3,6}\b")

    def _exact_candidates(self, query: str, names: list[str], filters: dict[str, Any] | None) -> list[tuple[str, dict[str, Any]]]:
        """Routage des identifiants exacts : une technique ou un numéro de règle cité dans la requête fait
        entrer sa fiche parmi les candidats, même si elle est noyée parmi les documents qui la mentionnent."""
        out: list[tuple[str, dict[str, Any]]] = []
        if "mitre_attack" in names:
            ids = [f"mitre:technique:{t.upper()}" for t in dict.fromkeys(self._ID_TECH.findall(query))][:5]
            out += [("mitre_attack", d) for d in self._retrieve("mitre_attack", ids) if self._matches(d, filters)]
        if "wazuh_rules" in names:
            ids = [f"wazuh:rule:{r}" for r in dict.fromkeys(self._ID_RULE.findall(query))][:5]
            out += [("wazuh_rules", d) for d in self._retrieve("wazuh_rules", ids) if self._matches(d, filters)]
        return out

    def _finish(self, query: str, hits: list[Hit], limit: int, rerank: bool, trace: dict[str, Any], t0: float,
                pref: str | None = None) -> SearchResult:
        if rerank and hits:
            rr = self.reranker()
            # Le cross-encoder ne relit que la tête de la liste fusionnée (coût linéaire en candidats)
            head_n = min(len(hits), max(2 * limit, 16))
            head, tail = hits[:head_n], hits[head_n:]
            scores = rr.scores(query, [f"{h.doc.get('title', '')}\n{h.doc.get('text', '')[:900]}" for h in head])
            max_rrf = max(h.rrf for h in hits) or 1.0
            for h, s in zip(head, scores):
                h.rerank = s
                h.score = 0.75 * s + 0.25 * (h.rrf / max_rrf) + exact_signals(query, h.doc)
            for h in tail:
                h.score = 0.25 * (h.rrf / max_rrf) + exact_signals(query, h.doc)
            trace["reranker"] = rr.name
            trace["reranked"] = head_n
        else:
            max_rrf = max((h.rrf for h in hits), default=1.0) or 1.0
            for h in hits:
                h.score = h.rrf / max_rrf + exact_signals(query, h.doc)
        if pref:
            for h in hits:
                plats = h.doc.get("platforms") or []
                if plats:
                    h.score += 0.1 if pref in plats else -0.15
            trace["prefer_platform"] = pref
        hits.sort(key=lambda h: -h.score)
        trace["elapsed_ms"] = int((time.time() - t0) * 1000)
        return SearchResult(hits[:limit], trace)

    # --- accès exacts ---
    def get(self, doc_id: str) -> dict[str, Any] | None:
        prefix = {"wazuh": "wazuh_rules", "mitre": "mitre_attack", "sigma": "sigma_rules", "nist": "incident_response",
                  "playbook": "incident_response", "elastic": "detection_guides", "splunk": "detection_guides"}
        coll = prefix.get(doc_id.split(":", 1)[0])
        for c in ([coll] if coll else self.config.collections):
            found = self._retrieve(c, [doc_id])
            if found:
                return found[0]
        return None

    def get_many(self, collection: str, doc_ids: list[str]) -> list[dict[str, Any]]:
        return self._retrieve(collection, doc_ids)

    def technique(self, technique_id: str) -> dict[str, Any] | None:
        t = normalize_technique(technique_id)
        found = self._retrieve("mitre_attack", [f"mitre:technique:{t}"]) if t else []
        return found[0] if found else None

    def wazuh_rule(self, rule_id: str, depth: int = 3) -> dict[str, Any] | None:
        rule = self._retrieve("wazuh_rules", [f"wazuh:rule:{rule_id}"])
        if not rule:
            return None
        doc = rule[0]
        parents: list[dict[str, Any]] = []
        frontier = list(dict.fromkeys((doc.get("extra", {}).get("if_sid") or []) + (doc.get("extra", {}).get("if_matched_sid") or [])))
        seen = {rule_id}
        level = 0
        while frontier and level < depth:
            ids = [p for p in frontier if p not in seen]
            seen.update(ids)
            found = self._retrieve("wazuh_rules", [f"wazuh:rule:{p}" for p in ids])
            parents.extend(found)
            frontier = [x for f in found for x in (f.get("extra", {}).get("if_sid") or []) + (f.get("extra", {}).get("if_matched_sid") or [])]
            level += 1
        children = self._retrieve("wazuh_rules", [f"wazuh:rule:{c}" for c in (doc.get("extra", {}).get("children") or [])[:12]])
        decoder_name = doc.get("extra", {}).get("decoded_as") or next(
            (p.get("extra", {}).get("decoded_as") for p in parents if p.get("extra", {}).get("decoded_as")), None)
        decoder = self._retrieve("wazuh_rules", [f"wazuh:decoder:{decoder_name}"]) if decoder_name else []
        return {"rule": doc, "parents": parents, "children": children, "decoder": decoder[0] if decoder else None}

    # --- récupération guidée par l'alerte ---
    def alert_context(self, alert: dict[str, Any], *, per_collection: int = 3, rerank: bool = True) -> dict[str, Any]:
        t0 = time.time()
        rule = alert.get("rule") or {}
        rid = str(rule.get("id") or "").strip()
        trace: list[dict[str, Any]] = []

        rule_info = self.wazuh_rule(rid) if rid else None
        rule_doc = (rule_info or {}).get("rule")
        trace.append({"step": "wazuh_rule_lookup", "rule_id": rid or None, "found": bool(rule_doc),
                      "parents": [p.get("rule_id") for p in (rule_info or {}).get("parents", [])],
                      "decoder": ((rule_info or {}).get("decoder") or {}).get("extra", {}).get("decoder_name")})

        origin: dict[str, str] = {}
        alert_mitre = rule.get("mitre", {}).get("id") if isinstance(rule.get("mitre"), dict) else None
        for t in alert_mitre or []:
            if normalize_technique(t):
                origin.setdefault(normalize_technique(t), "alerte")
        for t in (rule_doc or {}).get("mitre_ids", []):
            if "." in t or not any(x.startswith(t + ".") for x in (rule_doc or {}).get("mitre_ids", [])):
                origin.setdefault(t, "règle")
        if not origin:
            for p in (rule_info or {}).get("parents", []):
                for t in p.get("mitre_ids", []):
                    origin.setdefault(t, f"règle parente {p.get('rule_id')}")
        techniques = list(origin)
        tech_docs = self.get_many("mitre_attack", [f"mitre:technique:{t}" for t in techniques])
        trace.append({"step": "mitre_mapping", "techniques": [{"id": t, "origin": o} for t, o in origin.items()],
                      "found": [d.get("extra", {}).get("technique_id") for d in tech_docs]})

        query = self.alert_query(alert, rule_doc, tech_docs)
        platform = self._platform(alert)
        expanded = expand_techniques(techniques)
        detections: dict[str, list[dict[str, Any]]] = {}
        for label, coll, source in (("sigma", "sigma_rules", None), ("elastic", "detection_guides", "Elastic"),
                                    ("splunk", "detection_guides", "Splunk")):
            filters: dict[str, Any] = {"source": source} if source else {}
            if source == "Splunk":
                filters["document_type"] = "detection_rule"
            res = self.search(query, collections=[coll], filters={**filters, "mitre_ids": expanded} if expanded else filters,
                              limit=per_collection, rerank=rerank)
            used_filter = bool(expanded)
            if expanded and len(res.hits) < per_collection:
                extra = self.search(query, collections=[coll], filters=filters, limit=per_collection, rerank=rerank)
                known = {h.doc["doc_id"] for h in res.hits}
                res.hits.extend(h for h in extra.hits if h.doc["doc_id"] not in known)
                res.hits = res.hits[:per_collection]
            if platform:
                res.hits.sort(key=lambda h: -(h.score + (0.05 if platform in (h.doc.get("platforms") or []) else 0)))
            detections[label] = [self._evidence(h) for h in res.hits]
            trace.append({"step": f"hybrid_search:{label}", "collection": coll, "mitre_filter": expanded if used_filter else [],
                          "results": len(res.hits), "reranker": res.trace.get("reranker"), "elapsed_ms": res.trace.get("elapsed_ms")})

        proc_query = f"{query}\nincident response triage investigation containment"
        procedures = self.search(proc_query, collections=["incident_response"],
                                 filters={"source": "Playbook", "mitre_ids": expanded} if expanded else {"source": "Playbook"},
                                 limit=per_collection + 2, rerank=rerank)
        if not procedures.hits:
            procedures = self.search(proc_query, collections=["incident_response"], filters={"source": "Playbook"},
                                     limit=per_collection + 2, rerank=rerank)
        tactic_names = sorted({t for d in tech_docs for t in d.get("tactics", [])})
        nist_query = (f"incident analysis {' '.join(tactic_names)} detect analyze contain eradicate recover "
                      f"{(rule_doc or {}).get('title', rule.get('description', ''))}")
        guidance = self.search(nist_query, collections=["incident_response"], filters={"source": "NIST"},
                               limit=2, rerank=rerank)
        trace.append({"step": "hybrid_search:incident_response", "procedures": len(procedures.hits), "nist": len(guidance.hits)})

        related = self.search(query, collections=["mitre_attack"], filters={"document_type": "technique"},
                              limit=per_collection + len(techniques), rerank=rerank)
        related_hits = [h for h in related.hits if h.doc.get("extra", {}).get("technique_id") not in origin][:per_collection]
        trace.append({"step": "semantic_technique_candidates", "results": len(related_hits)})

        ctx = {
            "alert": {"id": alert.get("id"), "rule_id": rid, "description": rule.get("description"), "level": rule.get("level"),
                      "agent": (alert.get("agent") or {}).get("name"), "platform": platform},
            "query": query,
            "rule": self._rule_view(rule_info) if rule_info else None,
            "techniques": [self._technique_view(d, origin) for d in tech_docs],
            "detections": detections,
            "procedures": [self._evidence(h) for h in procedures.hits],
            "guidance": [self._evidence(h) for h in guidance.hits],
            "related_techniques": [self._evidence(h) for h in related_hits],
            "trace": trace,
            "elapsed_ms": int((time.time() - t0) * 1000),
            "index": {"encoder": (self.state.get("index") or {}).get("encoder"), "reranker": getattr(self._reranker, "name", None)},
        }
        ctx["references"] = self.references(ctx)
        return ctx

    # --- vues ---
    @staticmethod
    def alert_query(alert: dict[str, Any], rule_doc: dict[str, Any] | None, tech_docs: list[dict[str, Any]]) -> str:
        rule = alert.get("rule") or {}
        data = alert.get("data") or {}
        parts = [str(rule.get("description") or (rule_doc or {}).get("title", ""))]
        win = (data.get("win") or {}).get("eventdata") or {}
        for key in ("commandLine", "image", "parentImage", "targetObject", "targetImage", "queryName", "targetFilename"):
            if win.get(key):
                parts.append(f"{key}: {one_line(str(win[key]), 300)}")
        for key in ("srcip", "srcuser", "dstuser", "command", "url"):
            if data.get(key):
                parts.append(f"{key}: {one_line(str(data[key]), 200)}")
        audit = data.get("audit") or {}
        if audit.get("command") or audit.get("exe"):
            parts.append(f"command: {one_line(str(audit.get('command') or audit.get('exe')), 200)}")
        vuln = data.get("vulnerability") or {}
        if vuln.get("cve"):
            parts.append(f"{vuln.get('cve')} {(vuln.get('package') or {}).get('name', '')} {one_line(str(vuln.get('title', '')), 200)}")
        if alert.get("full_log") and len(parts) < 3:
            parts.append(one_line(str(alert["full_log"]), 300))
        groups = rule.get("groups") or (rule_doc or {}).get("tags") or []
        if groups:
            parts.append("groups: " + ", ".join(map(str, groups[:8])))
        for d in tech_docs[:3]:
            parts.append(d.get("title", ""))
        return "\n".join(p for p in parts if p)

    @staticmethod
    def _platform(alert: dict[str, Any]) -> str | None:
        decoder = ((alert.get("decoder") or {}).get("name") or "").lower()
        groups = [str(g).lower() for g in (alert.get("rule") or {}).get("groups", [])]
        if "windows" in decoder or any(g in {"windows", "sysmon"} for g in groups) or (alert.get("data") or {}).get("win"):
            return "Windows"
        if decoder in LINUX_DECODERS or any(g in LINUX_DECODERS for g in groups):
            return "Linux"
        return None

    @staticmethod
    def _evidence(h: Hit) -> dict[str, Any]:
        s = h.summary()
        extra = h.doc.get("extra") or {}
        for key in ("investigation_steps", "falsepositives", "false_positives", "phase", "playbook", "csf_elements", "logsource",
                    "data_sources", "known_false_positives", "status"):
            if extra.get(key):
                s[key] = extra[key] if not isinstance(extra[key], str) else extra[key][:1500]
        s["content"] = (h.doc.get("content") or "")[:4000]
        s["content_format"] = h.doc.get("content_format")
        return s

    @staticmethod
    def _rule_view(info: dict[str, Any]) -> dict[str, Any]:
        def brief(d: dict[str, Any]) -> dict[str, Any]:
            return {"doc_id": d.get("doc_id"), "rule_id": d.get("rule_id"), "title": d.get("title"), "level": d.get("level"),
                    "mitre_ids": d.get("mitre_ids", []), "source_url": d.get("source_url")}
        rule = info["rule"]
        extra = rule.get("extra") or {}
        return {**brief(rule), "content": rule.get("content"), "groups": rule.get("tags", []), "severity": rule.get("severity"),
                "frequency": extra.get("frequency"), "timeframe": extra.get("timeframe"), "same": extra.get("same", []),
                "conditions": extra.get("conditions", []), "compliance": extra.get("compliance", []),
                "version": rule.get("version"), "license": rule.get("license"),
                "parents": [brief(p) for p in info.get("parents", [])], "children": [brief(c) for c in info.get("children", [])],
                "decoder": brief(info["decoder"]) | {"fields": (info["decoder"].get("extra") or {}).get("fields", [])}
                if info.get("decoder") else None}

    @staticmethod
    def _technique_view(d: dict[str, Any], origin: dict[str, str]) -> dict[str, Any]:
        extra = d.get("extra") or {}
        tid = extra.get("technique_id")
        return {"doc_id": d.get("doc_id"), "id": tid, "name": extra.get("name"), "title": d.get("title"),
                "tactics": d.get("tactics", []), "origin": origin.get(tid, ""), "detection": extra.get("detection", [])[:3],
                "data_components": extra.get("data_components", []), "mitigations": extra.get("mitigations", [])[:8],
                "groups": extra.get("groups", [])[:10], "source_url": d.get("source_url")}

    @staticmethod
    def references(ctx: dict[str, Any]) -> list[dict[str, Any]]:
        refs: list[dict[str, Any]] = []
        seen: set[str] = set()

        def add(doc_id: str | None, title: str | None, source: str | None, url: str | None, role: str) -> None:
            if doc_id and doc_id not in seen:
                seen.add(doc_id)
                refs.append({"doc_id": doc_id, "title": title, "source": source, "url": url, "role": role})

        rule = ctx.get("rule") or {}
        add(rule.get("doc_id"), rule.get("title"), "Wazuh", rule.get("source_url"), "règle déclenchée")
        for p in rule.get("parents", []):
            add(p.get("doc_id"), p.get("title"), "Wazuh", p.get("source_url"), "règle parente")
        for t in ctx.get("techniques", []):
            add(t.get("doc_id"), t.get("title"), "MITRE ATT&CK", t.get("source_url"), "technique")
        for label, hits in (ctx.get("detections") or {}).items():
            for h in hits:
                add(h.get("doc_id"), h.get("title"), h.get("source"), h.get("source_url"), f"détection équivalente ({label})")
        for h in ctx.get("procedures", []):
            add(h.get("doc_id"), h.get("title"), h.get("source"), h.get("source_url"), "procédure")
        for h in ctx.get("guidance", []):
            add(h.get("doc_id"), h.get("title"), h.get("source"), h.get("source_url"), "méthodologie")
        return refs

    def stats(self) -> dict[str, Any]:
        self._refresh_state()
        manifest = read_manifest(self.config.corpus_dir)
        counts = self.index.counts()
        return {
            "status": self.state.get("status"), "error": self.state.get("error"), "progress": self.state.get("progress"),
            "messages": self.state.get("messages", []),
            "backend": "qdrant-server" if self.config.qdrant_url else ("qdrant-memory" if not self.index.storage_dir else "qdrant-local"),
            "encoder": (self.state.get("index") or {}).get("encoder"), "dim": (self.state.get("index") or {}).get("dim"),
            "reranker": getattr(self._reranker, "name", None) or self.config.reranker_model,
            "built_at": (self.state.get("index") or {}).get("built_at"),
            "fingerprint": manifest.get("fingerprint"), "index_fingerprint": (self.state.get("index") or {}).get("fingerprint"),
            "collections": {c: {"description": COLLECTIONS[c], "indexed": counts.get(c, 0),
                                "documents": (manifest.get("collections", {}).get(c) or {}).get("documents", 0),
                                "sources": (manifest.get("collections", {}).get(c) or {}).get("sources", {}),
                                "document_types": (manifest.get("collections", {}).get(c) or {}).get("document_types", {})}
                            for c in COLLECTIONS},
            "sources": manifest.get("sources", {}), "corpus_generated_at": manifest.get("generated_at"),
        }


_INSTANCES: dict[tuple[Any, ...], KnowledgeBase] = {}
_INSTANCES_LOCK = threading.Lock()


def get_knowledge_base(settings: Any) -> KnowledgeBase:
    """Une instance par configuration (un seul client Qdrant embarqué par répertoire)."""
    cfg = KBConfig.from_settings(settings)
    key = (cfg.qdrant_path, cfg.qdrant_url, cfg.embedding_model, cfg.reranker_model, str(cfg.corpus_dir))
    with _INSTANCES_LOCK:
        if key not in _INSTANCES:
            _INSTANCES[key] = KnowledgeBase(cfg)
        return _INSTANCES[key]


def format_context(ctx: dict[str, Any], max_chars: int = 6000) -> str:
    """Bloc de connaissances pour un prompt LLM (références citables [KB:doc_id])."""
    lines: list[str] = []
    rule = ctx.get("rule")
    if rule:
        lines.append(f"[KB:{rule['doc_id']}] Règle Wazuh {rule['rule_id']} (niveau {rule.get('level')}) : {rule['title']}")
        if rule.get("frequency"):
            lines.append(f"  corrélation : {rule['frequency']} événements en {rule.get('timeframe')} s ({', '.join(rule.get('same', []))})")
        for p in rule.get("parents", [])[:3]:
            lines.append(f"  parente [KB:{p['doc_id']}] {p['title']}")
    for t in ctx.get("techniques", []):
        lines.append(f"[KB:{t['doc_id']}] {t['title']} — tactiques {', '.join(t['tactics'])} (origine : {t['origin']})")
        for det in t.get("detection", [])[:2]:
            lines.append(f"  détection : {one_line(det, 240)}")
    for label, hits in (ctx.get("detections") or {}).items():
        for h in hits:
            lines.append(f"[KB:{h['doc_id']}] {label} : {h['title']} — {one_line(h.get('snippet'), 200)}")
    for h in ctx.get("procedures", []):
        lines.append(f"[KB:{h['doc_id']}] {h['title']} — {one_line(h.get('snippet'), 260)}")
    for h in ctx.get("guidance", []):
        lines.append(f"[KB:{h['doc_id']}] {h['title']}")
    text = "\n".join(lines)
    return text if len(text) <= max_chars else text[: max_chars - 1] + "…"


def lexical_only(kb: KnowledgeBase) -> KnowledgeBase:
    kb._reranker = LexicalReranker()
    return kb
