"""Train the models of one dish: q10, q90 and q* on the whole history, plus the backtest."""

import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from sklearn.ensemble import HistGradientBoostingRegressor
from sklearn.inspection import permutation_importance
from sklearn.metrics import make_scorer, mean_pinball_loss

from app.ml.backtest import BacktestReport, backtest
from app.ml.features import FEATURES
from app.ml.synthetic import HistoryRow
from app.ml.train_core import HYPERPARAMS, Q_HIGH, Q_LOW, fit_quantile

MIN_ROWS = 30


@dataclass
class TrainedDish:
    models: dict[str, HistGradientBoostingRegressor]  # keys: q10, q90, qstar
    quantiles: dict[str, float]
    report: BacktestReport
    importances: dict[str, float]
    n_rows: int
    seconds: float
    hyperparams: dict[str, Any] = field(default_factory=lambda: dict(HYPERPARAMS))


def train_dish(
    rows: Sequence[HistoryRow], *, q_star: float, cost_stockout: float, cost_waste: float, seed: str
) -> TrainedDish:
    if len(rows) < MIN_ROWS:
        raise ValueError(f"Au moins {MIN_ROWS} jours d'historique sont nécessaires.")
    start = time.perf_counter()
    report = backtest(
        rows, q_star=q_star, cost_stockout=cost_stockout, cost_waste=cost_waste, seed=seed
    )
    x = np.array([r.x for r in rows])
    y = np.array([r.rate for r in rows])
    quantiles = {"q10": Q_LOW, "q90": Q_HIGH, "qstar": q_star}
    models = {key: fit_quantile(x, y, q) for key, q in quantiles.items()}

    scorer = make_scorer(mean_pinball_loss, alpha=q_star, greater_is_better=False)
    perm = permutation_importance(
        models["qstar"], x, y, scoring=scorer, n_repeats=5, random_state=42
    )
    raw = np.clip(perm.importances_mean, 0, None)
    total = float(raw.sum()) or 1.0
    importances = {name: float(v) / total for name, v in zip(FEATURES, raw, strict=True)}
    return TrainedDish(
        models=models,
        quantiles=quantiles,
        report=report,
        importances=importances,
        n_rows=len(rows),
        seconds=time.perf_counter() - start,
    )
