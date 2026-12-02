"""Ligne de commande de la base de connaissances.

    python -m rag.kb fetch [--only wazuh,sigma] [--force]   collecte des sources (knowledge/raw, sources.lock.json)
    python -m rag.kb build [--exclude elastic]              corpus normalisé (knowledge/corpus/*.jsonl.gz + manifeste)
    python -m rag.kb ti                                     instantanés KEV / NVD (knowledge/ti)
    python -m rag.kb index [--collections a,b] [--full]     index Qdrant (incrémental par défaut)
    python -m rag.kb all                                    fetch + build + ti + index
    python -m rag.kb stats                                  état de l'index et des sources
    python -m rag.kb search "sshd brute force" [--collection sigma_rules] [--mitre T1110] [--mode hybrid|dense|sparse]
    python -m rag.kb eval [--out docs/rag_eval.json]        évaluation de la recherche (ablation)
    python -m rag.kb models                                 téléchargement des modèles (BGE, reranker)
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from config.settings import load_settings


def _kb():
    from rag.kb.engine import get_knowledge_base

    return get_knowledge_base(load_settings())


def _index(args: argparse.Namespace) -> None:
    kb = _kb()
    last: dict[str, int] = {}
    t0 = time.time()

    def progress(name: str, done: int, total: int) -> None:
        if done == total or done - last.get(name, 0) >= 512:
            last[name] = done
            print(f"  {name:18s} {done:6d}/{total:<6d} {time.time() - t0:6.0f} s", flush=True)

    cols = [c for c in (args.collections or "").split(",") if c] or None
    meta = kb.build_index(cols, progress=progress, incremental=not args.full)
    print(json.dumps({k: v for k, v in meta.items() if k != "collections"}, indent=2))
    for name, st in meta["collections"].items():
        print(f"  {name:18s} {st}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rag.kb", description="Base de connaissances (RAG hybride Qdrant)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("fetch")
    p.add_argument("--only", default="")
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("build")
    p.add_argument("--exclude", default="")
    sub.add_parser("ti")
    p = sub.add_parser("index")
    p.add_argument("--collections", default="")
    p.add_argument("--full", action="store_true", help="reconstruction complète (sinon mise à jour incrémentale)")
    p = sub.add_parser("all")
    p.add_argument("--full", action="store_true")
    sub.add_parser("stats")
    p = sub.add_parser("search")
    p.add_argument("query")
    p.add_argument("--collection", action="append")
    p.add_argument("--mitre", default="")
    p.add_argument("--source", default="")
    p.add_argument("--mode", default="hybrid", choices=["hybrid", "dense", "sparse"])
    p.add_argument("--no-rerank", action="store_true")
    p.add_argument("-k", type=int, default=8)
    sub.add_parser("models")
    p = sub.add_parser("eval")
    p.add_argument("--out", default="")
    args = parser.parse_args(argv)

    if args.cmd in {"fetch", "all"}:
        from rag.kb.fetch import fetch

        print("Collecte des sources :")
        fetch(only=[x for x in getattr(args, "only", "").split(",") if x] or None, force=getattr(args, "force", False))
    if args.cmd in {"build", "all"}:
        from rag.kb.build import build_corpus

        print("Construction du corpus normalisé :")
        build_corpus(exclude={x for x in getattr(args, "exclude", "").split(",") if x})
    if args.cmd in {"ti", "all"}:
        from rag.kb.build import build_ti_snapshot

        print("Instantanés de TI structurée :")
        build_ti_snapshot()
    if args.cmd in {"index", "all"}:
        if args.cmd == "all":
            args.collections = ""
        print("Indexation Qdrant :")
        _index(args)
    if args.cmd == "stats":
        st = _kb().stats()
        print(json.dumps({k: st[k] for k in ("status", "backend", "encoder", "reranker", "built_at", "fingerprint")}, indent=2))
        for name, c in st["collections"].items():
            print(f"  {name:18s} {c['indexed']:6d} / {c['documents']:6d}  {c['sources']}")
    if args.cmd == "search":
        filters = {}
        if args.mitre:
            filters["mitre_ids"] = args.mitre.split(",")
        if args.source:
            filters["source"] = args.source
        res = _kb().search(args.query, collections=args.collection, filters=filters, limit=args.k, mode=args.mode,
                           rerank=not args.no_rerank)
        print(json.dumps({k: v for k, v in res.trace.items() if k != "query"}, ensure_ascii=False))
        for h in res.hits:
            s = h.summary(160)
            print(f"{s['score']:.3f}  d#{s['dense_rank'] or '-':<3} s#{s['sparse_rank'] or '-':<3}  [{s['source']}] {s['title'][:90]}  ({s['doc_id']})")
    if args.cmd == "models":
        from rag.kb.encoders import BGEEncoder
        from rag.kb.rerank import CrossEncoderReranker

        s = load_settings()
        enc = BGEEncoder(s.kb_embedding_model, cache_dir=s.kb_models_dir)
        rr = CrossEncoderReranker(s.kb_reranker_model, cache_dir=s.kb_models_dir)
        print(f"{enc.name} ({enc.dim} dim.) et {rr.name} disponibles dans {s.kb_models_dir}")
    if args.cmd == "eval":
        from evaluation.retrieval_eval import run

        report = run(_kb())
        print(json.dumps(report["summary"], indent=2, ensure_ascii=False))
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
