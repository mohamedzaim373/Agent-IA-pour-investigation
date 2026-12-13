"""Active models per dish: in-memory cache, persisted artifacts (joblib) and versions in the DB.

A dish's models are identified by a fingerprint of everything they depend on (history source and
content, dish ratio, Cr and Cs, hyperparameters). When it changes (menu edit, CSV import, new
costs), the next request retrains the dish; `force=True` retrains it anyway.
"""

import asyncio
import functools
import hashlib
import json
import logging
from concurrent.futures import Executor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingRegressor
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.ml.dataset import history_seed, load_history
from app.ml.synthetic import HistoryRow
from app.ml.train import TrainedDish, train_dish
from app.ml.train_core import HYPERPARAMS
from app.models import DataSource, Dish, ModelVersion, Service
from app.models._mixins import utcnow
from app.services.newsvendor import critical_ratio

logger = logging.getLogger(__name__)
MODEL_KEYS = ("q10", "q90", "qstar")


@dataclass
class ModelBundle:
    dish_id: int
    fingerprint: str
    models: dict[str, HistGradientBoostingRegressor]
    version_ids: dict[str, int]
    meta: dict[str, Any]  # report, importances, n_rows, source, seconds, trained_at, q_star

    def predict_rates(self, features: list[float]) -> dict[str, float]:
        x = np.array([features])
        return {key: float(model.predict(x)[0]) for key, model in self.models.items()}

    @property
    def qstar_version_id(self) -> int | None:
        return self.version_ids.get("qstar")


_cache: dict[int, ModelBundle] = {}
_locks: dict[int, asyncio.Lock] = {}
_executor: Executor | None = None  # None: default thread pool


def set_executor(executor: Executor | None) -> None:
    """Batch training (scripts/train_all.py) runs the CPU work in a process pool."""
    global _executor
    _executor = executor


def clear_cache() -> None:
    _cache.clear()


def fingerprint(
    seed: str, source: DataSource, rows: list[HistoryRow], cost_stockout: float, cost_waste: float
) -> str:
    payload: dict[str, Any] = {
        "seed": seed,
        "source": source.value,
        "cr": cost_stockout,
        "cs": cost_waste,
        "hp": HYPERPARAMS,
        "n": len(rows),
    }
    if source == DataSource.imported:
        payload["rows"] = [[*r.x, r.pieces] for r in rows]
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()[:24]


def _model_dir() -> Path:
    return Path(get_settings().model_dir)


def _save(dish_id: int, fp: str, trained: TrainedDish) -> dict[str, str]:
    folder = _model_dir() / f"dish_{dish_id}"
    folder.mkdir(parents=True, exist_ok=True)
    paths = {}
    for key, model in trained.models.items():
        path = folder / f"{fp}_{key}.joblib"
        joblib.dump(model, path)
        paths[key] = str(path)
    return paths


def _load(paths: dict[str, str]) -> dict[str, HistGradientBoostingRegressor]:
    return {key: joblib.load(path) for key, path in paths.items()}


async def _from_db(db: AsyncSession, dish_id: int, fp: str) -> ModelBundle | None:
    versions = list(
        await db.scalars(
            select(ModelVersion).where(
                ModelVersion.dish_id == dish_id, ModelVersion.is_active.is_(True)
            )
        )
    )
    by_key = {
        v.metrics_json.get("key"): v for v in versions if v.metrics_json.get("fingerprint") == fp
    }
    if set(MODEL_KEYS) - set(by_key):
        return None
    paths = {key: by_key[key].artifact_path for key in MODEL_KEYS}
    try:
        models = await asyncio.to_thread(_load, paths)
    except FileNotFoundError:  # artifacts lost (e.g. volume wiped): retrain
        return None
    raw_meta = by_key["qstar"].metrics_json.get("meta", {})
    meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
    return ModelBundle(dish_id, fp, models, {k: by_key[k].id for k in MODEL_KEYS}, meta)


async def get_bundle(
    db: AsyncSession,
    dish: Dish,
    service: Service,
    segment: str,
    cost_stockout: float,
    cost_waste: float,
    *,
    force: bool = False,
) -> ModelBundle:
    rows, source = await load_history(db, dish, service, segment)
    seed = history_seed(segment, service, dish)
    fp = fingerprint(seed, source, rows, cost_stockout, cost_waste)

    lock = _locks.setdefault(dish.id, asyncio.Lock())
    async with lock:
        cached = _cache.get(dish.id)
        if cached and cached.fingerprint == fp and not force:
            return cached
        if not force:
            stored = await _from_db(db, dish.id, fp)
            if stored is not None:
                _cache[dish.id] = stored
                return stored

        q_star = critical_ratio(cost_stockout, cost_waste)
        job = functools.partial(
            train_dish,
            rows,
            q_star=q_star,
            cost_stockout=cost_stockout,
            cost_waste=cost_waste,
            seed=f"{seed}|{q_star:.3f}",
        )
        trained = await asyncio.get_running_loop().run_in_executor(_executor, job)
        paths = await asyncio.to_thread(_save, dish.id, fp, trained)
        trained_at: datetime = utcnow()
        meta: dict[str, Any] = {
            "report": trained.report.as_dict(),
            "importances": trained.importances,
            "n_rows": trained.n_rows,
            "source": source.value,
            "seconds": round(trained.seconds, 3),
            "trained_at": trained_at.isoformat(),
            "q_star": q_star,
            "hyperparams": trained.hyperparams,
        }
        await db.execute(
            update(ModelVersion).where(ModelVersion.dish_id == dish.id).values(is_active=False)
        )
        version_ids: dict[str, int] = {}
        for key in MODEL_KEYS:
            version = ModelVersion(
                dish_id=dish.id,
                quantile=trained.quantiles[key],
                trained_at=trained_at,
                n_rows=trained.n_rows,
                metrics_json={
                    "key": key,
                    "fingerprint": fp,
                    **({"meta": meta} if key == "qstar" else {}),
                },
                artifact_path=paths[key],
                source=source,
                is_active=True,
            )
            db.add(version)
            await db.flush()
            version_ids[key] = version.id
        await db.commit()
        logger.info(
            "model trained",
            extra={"dish_id": dish.id, "rows": trained.n_rows, "seconds": meta["seconds"]},
        )
        bundle = ModelBundle(dish.id, fp, trained.models, version_ids, meta)
        _cache[dish.id] = bundle
        return bundle
