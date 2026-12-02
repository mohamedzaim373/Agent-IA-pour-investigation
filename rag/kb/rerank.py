"""Reranking des candidats : cross-encoder (ms-marco MiniLM via fastembed) ou repli lexical.

Le score final combine le score du reranker et des signaux exacts que la sémantique peut manquer :
identifiant de règle ou de technique cité dans la requête et présent dans les métadonnées.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any, Protocol

from rag.kb.text import tokenize

DEFAULT_RERANKER = "Xenova/ms-marco-MiniLM-L-6-v2"
_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_RULE_RE = re.compile(r"\b\d{3,6}\b")


class Reranker(Protocol):
    name: str

    def scores(self, query: str, passages: list[str]) -> list[float]: ...


class CrossEncoderReranker:
    def __init__(self, model_name: str = DEFAULT_RERANKER, cache_dir: str | Path | None = None):
        from fastembed.rerank.cross_encoder import TextCrossEncoder

        self.name = f"cross-encoder:{model_name}"
        self.model = TextCrossEncoder(model_name, cache_dir=str(cache_dir) if cache_dir else None)

    def scores(self, query: str, passages: list[str]) -> list[float]:
        if not passages:
            return []
        raw = list(self.model.rerank(query, passages, batch_size=32))
        return [1.0 / (1.0 + math.exp(-float(s))) for s in raw]  # logits -> [0, 1]


class LexicalReranker:
    """Recouvrement pondéré requête / titre et texte (sans modèle)."""

    name = "lexical"

    def scores(self, query: str, passages: list[str]) -> list[float]:
        q = set(tokenize(query))
        if not q:
            return [0.0] * len(passages)
        out = []
        for p in passages:
            head, _, rest = p.partition("\n")
            th, tr = set(tokenize(head)), set(tokenize(rest[:3000]))
            out.append(min(1.0, (2 * len(q & th) + len(q & tr)) / (2 * len(q))))
        return out


def load_reranker(model: str | None, cache_dir: str | Path | None, log=None) -> Reranker:
    if model and model.lower() not in {"lexical", "none"}:
        try:
            return CrossEncoderReranker(model, cache_dir=cache_dir)
        except Exception as exc:
            if log:
                log(f"reranker {model} indisponible ({type(exc).__name__}: {str(exc)[:160]}) ; repli lexical")
    return LexicalReranker()


LISTING_TYPES = {"group", "software", "campaign", "mitigation", "data_component"}


def exact_signals(query: str, payload: dict[str, Any]) -> float:
    """Bonus pour les correspondances exactes d'identifiants (technique, règle) : la fiche de la technique
    citée passe devant les documents qui la mentionnent seulement dans une liste (groupes, logiciels)."""
    bonus = 0.0
    techniques = {t.upper() for t in _TECH_RE.findall(query)}
    if techniques:
        own = (payload.get("extra") or {}).get("technique_id")
        if own and own in techniques:
            bonus += 0.6
        elif payload.get("document_type") not in LISTING_TYPES and techniques & set(payload.get("mitre_ids") or []):
            bonus += 0.15
    rule_id = payload.get("rule_id")
    if rule_id and rule_id in set(_RULE_RE.findall(query)):
        bonus += 0.25
    return bonus
