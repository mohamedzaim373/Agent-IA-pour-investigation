"""Quantile gradient boosting: one regressor per quantile (rule 4.3)."""

from typing import Any

import numpy as np
from sklearn.ensemble import HistGradientBoostingRegressor

Q_LOW = 0.10
Q_HIGH = 0.90
Q_MID = 0.50

HYPERPARAMS: dict[str, Any] = {
    "max_iter": 200,
    "learning_rate": 0.08,
    "max_depth": 3,
    "min_samples_leaf": 8,
    "random_state": 42,
}


def fit_quantile(x: np.ndarray, y: np.ndarray, quantile: float) -> HistGradientBoostingRegressor:
    model = HistGradientBoostingRegressor(loss="quantile", quantile=quantile, **HYPERPARAMS)
    return model.fit(x, y)
