"""Index Qdrant : une collection par domaine, vecteur dense nommé « dense » et vecteur creux « bm25 ».

Modes :
- embarqué (défaut) : `QdrantClient(path=KB_QDRANT_PATH)`, aucun service à déployer ;
- serveur : `KB_QDRANT_URL=http://qdrant:6333` (profil Docker `qdrant`), recommandé dès que
  plusieurs processus accèdent à l'index ;
- mémoire : `KB_QDRANT_PATH=:memory:` (tests).

L'index enregistre l'empreinte du corpus et l'encodeur utilisés : il est reconstruit seulement
si l'un des deux change.
"""

from __future__ import annotations

import atexit
import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from qdrant_client import QdrantClient, models

from rag.kb.encoders import BM25SparseEncoder, DenseEncoder, LSAEncoder
from rag.kb.schema import COLLECTIONS, KBDocument

PAYLOAD_KEYWORDS = ("doc_id", "rule_id", "mitre_ids", "source", "document_type", "tactics", "platforms", "severity", "tags")
META_FILE = "kb_index_meta.json"
_NS = uuid.UUID("6f1c7a52-3d2e-4f0b-9a55-0c4b8f3e2a11")


def point_id(doc_id: str) -> str:
    return str(uuid.uuid5(_NS, doc_id))


def make_client(path: str | None = None, url: str | None = None, api_key: str | None = None) -> QdrantClient:
    if url:
        return QdrantClient(url=url, api_key=api_key or None, timeout=60)
    if not path or path == ":memory:":
        return QdrantClient(location=":memory:")
    Path(path).mkdir(parents=True, exist_ok=True)
    client = QdrantClient(path=path)
    atexit.register(_close_quietly, client)  # libère le verrou du stockage embarqué avant l'arrêt de l'interpréteur
    return client


def _close_quietly(client: QdrantClient) -> None:
    try:
        client.close()
    except Exception:
        pass


def build_filter(filters: dict[str, Any] | None) -> models.Filter | None:
    """{champ: valeur | [valeurs]} ; listes = « au moins une » ; min_level / max_level sur le niveau."""
    if not filters:
        return None
    must: list[models.FieldCondition] = []
    for key, value in filters.items():
        if value in (None, "", [], ()):
            continue
        if key == "min_level":
            must.append(models.FieldCondition(key="level", range=models.Range(gte=int(value))))
        elif key == "max_level":
            must.append(models.FieldCondition(key="level", range=models.Range(lte=int(value))))
        elif isinstance(value, (list, tuple, set)):
            must.append(models.FieldCondition(key=key, match=models.MatchAny(any=[str(v) for v in value])))
        else:
            must.append(models.FieldCondition(key=key, match=models.MatchValue(value=str(value))))
    return models.Filter(must=must) if must else None


def _payload(doc: KBDocument) -> dict[str, Any]:
    data = doc.to_dict()
    data.setdefault("mitre_ids", [])
    return data


class KBIndex:
    def __init__(self, client: QdrantClient, storage_dir: Path | None = None):
        self.client = client
        self.storage_dir = storage_dir
        self._lock = threading.RLock()

    # --- métadonnées de l'index (fichier à côté du stockage, ou collection _kb_meta en mode serveur) ---
    def read_meta(self) -> dict[str, Any]:
        if self.storage_dir and (self.storage_dir / META_FILE).exists():
            return json.loads((self.storage_dir / META_FILE).read_text(encoding="utf-8"))
        if self.client.collection_exists("_kb_meta"):
            pts = self.client.retrieve("_kb_meta", [point_id("meta")], with_payload=True)
            return dict(pts[0].payload) if pts else {}
        return {}

    def write_meta(self, meta: dict[str, Any]) -> None:
        if self.storage_dir:
            self.storage_dir.mkdir(parents=True, exist_ok=True)
            (self.storage_dir / META_FILE).write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
            return
        if not self.client.collection_exists("_kb_meta"):
            self.client.create_collection("_kb_meta", vectors_config={})
        self.client.upsert("_kb_meta", [models.PointStruct(id=point_id("meta"), vector={}, payload=meta)])

    def counts(self) -> dict[str, int]:
        out = {}
        for c in COLLECTIONS:
            try:
                out[c] = self.client.count(c, exact=True).count if self.client.collection_exists(c) else 0
            except Exception:
                out[c] = 0
        return out

    # --- construction ---
    def recreate_collection(self, name: str, dim: int) -> None:
        if self.client.collection_exists(name):
            self.client.delete_collection(name)
        self.client.create_collection(
            name,
            vectors_config={"dense": models.VectorParams(size=dim, distance=models.Distance.COSINE)},
            sparse_vectors_config={"bm25": models.SparseVectorParams(modifier=models.Modifier.IDF)},
        )
        if self.storage_dir is None and not self._is_local():  # index de charge utile : mode serveur seulement
            for key in PAYLOAD_KEYWORDS:
                self.client.create_payload_index(name, key, field_schema=models.PayloadSchemaType.KEYWORD)
            self.client.create_payload_index(name, "level", field_schema=models.PayloadSchemaType.INTEGER)

    def _is_local(self) -> bool:
        return type(getattr(self.client, "_client", None)).__name__ == "QdrantLocal"

    def index_collection(self, name: str, docs: list[KBDocument], dense: DenseEncoder, *, batch: int = 128,
                         progress: Callable[[int, int], None] | None = None) -> dict[str, Any]:
        sparse = BM25SparseEncoder().fit(d.text for d in docs)
        self.recreate_collection(name, dense.dim)
        t0 = time.time()
        for start in range(0, len(docs), batch):
            chunk = docs[start:start + batch]
            vectors = dense.encode_documents([d.text for d in chunk])
            points = []
            for doc, vec in zip(chunk, vectors):
                idx, val = sparse.encode_document(doc.text)
                points.append(models.PointStruct(
                    id=point_id(doc.doc_id),
                    vector={"dense": vec.tolist(), "bm25": models.SparseVector(indices=idx, values=val)},
                    payload=_payload(doc)))
            with self._lock:
                self.client.upsert(name, points, wait=True)
            if progress:
                progress(min(start + batch, len(docs)), len(docs))
        return {"documents": len(docs), "avgdl": sparse.avgdl, "seconds": round(time.time() - t0, 1)}

    def sync_collection(self, name: str, docs: list[KBDocument], dense: DenseEncoder, *, batch: int = 128,
                        progress: Callable[[int, int], None] | None = None) -> dict[str, Any]:
        """Mise à jour incrémentale : seuls les documents dont le texte indexé a changé sont ré-encodés
        (modèle dense) ; les autres reçoivent leur nouvelle charge utile et leur vecteur BM25 recalculé
        (la longueur moyenne des documents peut avoir changé) ; les documents disparus sont supprimés."""
        t0 = time.time()
        stored: dict[str, str] = {}
        offset = None
        while True:
            with self._lock:
                pts, offset = self.client.scroll(name, limit=1024, offset=offset, with_payload=["doc_id", "text"],
                                                 with_vectors=False)
            for p in pts:
                stored[str(p.payload.get("doc_id"))] = str(p.payload.get("text", ""))
            if offset is None:
                break
        sparse = BM25SparseEncoder().fit(d.text for d in docs)
        changed = [d for d in docs if stored.get(d.doc_id) != d.text]
        same = [d for d in docs if stored.get(d.doc_id) == d.text]
        removed = sorted(set(stored) - {d.doc_id for d in docs})
        done = 0
        for start in range(0, len(changed), batch):
            chunk = changed[start:start + batch]
            vectors = dense.encode_documents([d.text for d in chunk])
            points = []
            for doc, vec in zip(chunk, vectors):
                idx, val = sparse.encode_document(doc.text)
                points.append(models.PointStruct(id=point_id(doc.doc_id), payload=_payload(doc),
                                                 vector={"dense": vec.tolist(), "bm25": models.SparseVector(indices=idx, values=val)}))
            with self._lock:
                self.client.upsert(name, points, wait=True)
            done += len(chunk)
            if progress:
                progress(done, len(docs))
        for start in range(0, len(same), 512):
            chunk = same[start:start + 512]
            with self._lock:
                self.client.update_vectors(name, [models.PointVectors(id=point_id(d.doc_id), vector={"bm25": models.SparseVector(
                    indices=(enc := sparse.encode_document(d.text))[0], values=enc[1])}) for d in chunk], wait=True)
                for d in chunk:
                    self.client.overwrite_payload(name, payload=_payload(d), points=[point_id(d.doc_id)], wait=False)
            done += len(chunk)
            if progress:
                progress(done, len(docs))
        if removed:
            with self._lock:
                self.client.delete(name, points_selector=models.PointIdsList(points=[point_id(r) for r in removed]), wait=True)
        return {"documents": len(docs), "avgdl": sparse.avgdl, "seconds": round(time.time() - t0, 1),
                "reembedded": len(changed), "unchanged": len(same), "removed": len(removed), "mode": "incremental"}

    def build(self, docs_by_collection: dict[str, list[KBDocument]], dense: DenseEncoder, *, fingerprint: str,
              progress: Callable[[str, int, int], None] | None = None, lsa_path: Path | None = None,
              incremental: bool = True) -> dict[str, Any]:
        if isinstance(dense, LSAEncoder) and lsa_path is not None:
            dense.save(lsa_path)
        previous = self.read_meta()
        same_encoder = previous.get("encoder") == dense.name and previous.get("dim") == dense.dim
        partial = set(docs_by_collection) != set(COLLECTIONS) and same_encoder
        stats: dict[str, Any] = dict(previous.get("collections", {})) if partial else {}
        for name, docs in docs_by_collection.items():
            cb = (lambda d, t, n=name: progress(n, d, t)) if progress else None
            if incremental and same_encoder and not isinstance(dense, LSAEncoder) and self.client.collection_exists(name):
                stats[name] = self.sync_collection(name, docs, dense, progress=cb)
            else:
                stats[name] = self.index_collection(name, docs, dense, progress=cb)
        meta = {"fingerprint": fingerprint, "encoder": dense.name, "dim": dense.dim,
                "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "collections": stats}
        self.write_meta(meta)
        return meta

    # --- recherche ---
    def dense_search(self, collection: str, vector: list[float], limit: int, flt: models.Filter | None) -> list[Any]:
        with self._lock:
            return self.client.query_points(collection, query=vector, using="dense", limit=limit, query_filter=flt,
                                            with_payload=True).points

    def sparse_search(self, collection: str, indices: list[int], values: list[float], limit: int,
                      flt: models.Filter | None) -> list[Any]:
        if not indices:
            return []
        with self._lock:
            return self.client.query_points(collection, query=models.SparseVector(indices=indices, values=values),
                                            using="bm25", limit=limit, query_filter=flt, with_payload=True).points

    def retrieve(self, collection: str, doc_ids: list[str]) -> list[dict[str, Any]]:
        if not doc_ids or not self.client.collection_exists(collection):
            return []
        with self._lock:
            pts = self.client.retrieve(collection, [point_id(d) for d in doc_ids], with_payload=True)
        order = {point_id(d): i for i, d in enumerate(doc_ids)}
        return [dict(p.payload) for p in sorted(pts, key=lambda p: order.get(str(p.id), 0))]

    def scroll(self, collection: str, flt: models.Filter | None, limit: int = 50) -> list[dict[str, Any]]:
        if not self.client.collection_exists(collection):
            return []
        with self._lock:
            pts, _ = self.client.scroll(collection, scroll_filter=flt, limit=limit, with_payload=True)
        return [dict(p.payload) for p in pts]
