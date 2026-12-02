"""Encodeurs : dense (BGE via fastembed, repli TF-IDF/LSA) et creux (BM25).

- Dense : BAAI/bge-small-en-v1.5 (ONNX quantifié, 384 dimensions, CPU) téléchargé une fois dans
  KB_MODELS_DIR. Les requêtes reçoivent l'instruction BGE de recherche de passages. Si le modèle
  n'est pas disponible (pas de réseau), un modèle TF-IDF + LSA est entraîné sur le corpus et
  enregistré avec l'index : la recherche reste hybride, avec une sémantique plus faible.
- Creux : BM25 calculé côté client (saturation du TF, normalisation par la longueur) ; l'IDF est
  calculé par Qdrant (modificateur IDF de la collection). Les termes sont hachés sur 32 bits.
"""

from __future__ import annotations

import hashlib
import os
import pickle
from collections import Counter
from pathlib import Path
from typing import Iterable, Protocol

import numpy as np

from rag.kb.text import tokenize

os.environ.setdefault("HF_HUB_DISABLE_XET", "1")  # téléchargement HTTPS classique (CDN), sans protocole Xet

BGE_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"


class DenseEncoder(Protocol):
    name: str
    dim: int

    def encode_documents(self, texts: list[str]) -> np.ndarray: ...

    def encode_query(self, text: str) -> np.ndarray: ...


class BGEEncoder:
    def __init__(self, model_name: str = DEFAULT_MODEL, cache_dir: str | Path | None = None, threads: int | None = None):
        from fastembed import TextEmbedding

        self.model_name = model_name
        self.name = f"fastembed:{model_name}"
        self.model = TextEmbedding(model_name, cache_dir=str(cache_dir) if cache_dir else None, threads=threads)
        self.dim = int(np.asarray(next(iter(self.model.embed(["dimension"])))).shape[0])
        self.query_prefix = BGE_QUERY_PREFIX if "bge" in model_name.lower() and "-zh" not in model_name else ""

    def encode_documents(self, texts: list[str]) -> np.ndarray:
        return np.asarray(list(self.model.embed(texts, batch_size=64)), dtype=np.float32)

    def encode_query(self, text: str) -> np.ndarray:
        return np.asarray(next(iter(self.model.embed([self.query_prefix + text]))), dtype=np.float32)


class LSAEncoder:
    """Repli sans modèle téléchargé : TF-IDF (unigrammes et bigrammes) + SVD tronquée, normalisé L2."""

    def __init__(self, n_components: int = 256):
        from sklearn.decomposition import TruncatedSVD
        from sklearn.feature_extraction.text import TfidfVectorizer

        self.vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), sublinear_tf=True, min_df=2, max_df=0.4,
                                          max_features=200_000, token_pattern=r"(?u)\b[a-zA-Z][a-zA-Z0-9_.\-]+\b")
        self.svd = TruncatedSVD(n_components=n_components, random_state=42)
        self.dim = n_components
        self.name = f"tfidf-lsa-{n_components}"
        self.fitted = False

    def fit(self, texts: list[str]) -> "LSAEncoder":
        matrix = self.vectorizer.fit_transform(texts)
        n = min(self.dim, max(2, matrix.shape[1] - 1), max(2, matrix.shape[0] - 1))
        self.svd.set_params(n_components=n)
        self.svd.fit(matrix)
        self.dim, self.name, self.fitted = n, f"tfidf-lsa-{n}", True
        return self

    def _encode(self, texts: list[str]) -> np.ndarray:
        x = self.svd.transform(self.vectorizer.transform(texts)).astype(np.float32)
        norms = np.linalg.norm(x, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        return x / norms

    def encode_documents(self, texts: list[str]) -> np.ndarray:
        return self._encode(texts)

    def encode_query(self, text: str) -> np.ndarray:
        return self._encode([text])[0]

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as fh:
            pickle.dump({"vectorizer": self.vectorizer, "svd": self.svd, "dim": self.dim}, fh)

    @classmethod
    def load(cls, path: Path) -> "LSAEncoder":
        with path.open("rb") as fh:
            state = pickle.load(fh)  # fichier produit localement par build_index (non téléchargé)
        enc = cls.__new__(cls)
        enc.vectorizer, enc.svd, enc.dim = state["vectorizer"], state["svd"], state["dim"]
        enc.name, enc.fitted = f"tfidf-lsa-{enc.dim}", True
        return enc


def load_dense_encoder(model: str, cache_dir: str | Path | None, lsa_path: Path | None = None,
                       log=None) -> DenseEncoder | None:
    """`model` : nom fastembed (BAAI/bge-small-en-v1.5...) ou « lsa ». Retourne None si indisponible."""
    if model and model.lower() not in {"lsa", "tfidf", "none"}:
        try:
            return BGEEncoder(model, cache_dir=cache_dir)
        except Exception as exc:  # modèle non téléchargeable, fastembed absent
            if log:
                log(f"modèle d'embeddings {model} indisponible ({type(exc).__name__}: {str(exc)[:160]}) ; repli LSA")
    if lsa_path is not None and lsa_path.exists():
        return LSAEncoder.load(lsa_path)
    return None


# --- BM25 creux ---

def term_index(token: str) -> int:
    return int.from_bytes(hashlib.blake2b(token.encode("utf-8"), digest_size=4).digest(), "big")


class BM25SparseEncoder:
    def __init__(self, k1: float = 1.2, b: float = 0.75, avgdl: float = 100.0):
        self.k1, self.b, self.avgdl = k1, b, avgdl

    def fit(self, texts: Iterable[str]) -> "BM25SparseEncoder":
        lengths = [len(tokenize(t)) for t in texts]
        self.avgdl = (sum(lengths) / len(lengths)) if lengths else 100.0
        return self

    def encode_document(self, text: str) -> tuple[list[int], list[float]]:
        tokens = tokenize(text)
        dl = len(tokens) or 1
        counts = Counter(tokens)
        weights: dict[int, float] = {}
        norm = self.k1 * (1 - self.b + self.b * dl / self.avgdl)
        for tok, tf in counts.items():
            idx = term_index(tok)
            weights[idx] = weights.get(idx, 0.0) + tf * (self.k1 + 1) / (tf + norm)
        items = sorted(weights.items())
        return [i for i, _ in items], [w for _, w in items]

    def encode_query(self, text: str) -> tuple[list[int], list[float]]:
        weights: dict[int, float] = {}
        for tok in tokenize(text):
            idx = term_index(tok)
            weights[idx] = 1.0
        items = sorted(weights.items())
        return [i for i, _ in items], [w for _, w in items]
