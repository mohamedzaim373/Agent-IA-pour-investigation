import math

import numpy as np
import pytest

from app.ml.backtest import backtest
from app.ml.synthetic import generate_history, seed_key
from app.ml.train import MIN_ROWS, train_dish

Q_STAR = 6 / 9
DISHES = [
    ("hotel", "Petit-déjeuner", "Crêpes", 0.8),
    ("restaurant", "Déjeuner", "Couscous", 0.45),
    ("cafe", "Après-midi", "Thé à la menthe", 0.9),
]


@pytest.fixture(scope="module")
def crepes():
    rows = generate_history("hotel", "Petit-déjeuner", "Crêpes", 0.8)
    seed = seed_key("hotel", "Petit-déjeuner", "Crêpes", 0.8)
    return rows, train_dish(rows, q_star=Q_STAR, cost_stockout=6, cost_waste=3, seed=seed)


def test_three_quantile_models_ordered(crepes) -> None:  # type: ignore[no-untyped-def]
    rows, trained = crepes
    x = np.array([r.x for r in rows])
    low = trained.models["q10"].predict(x)
    high = trained.models["q90"].predict(x)
    star = trained.models["qstar"].predict(x)
    for i, r in enumerate(rows):
        att = r.expected_clients
        lo = math.floor(low[i] * att)
        hi = max(lo, math.ceil(high[i] * att))
        level = min(max(math.ceil(star[i] * att), lo), hi)
        assert lo <= level <= hi
    # q* = 0.667 sits between q10 and q90 on average
    assert low.mean() < star.mean() < high.mean()


@pytest.mark.parametrize(("segment", "service", "name", "ratio"), DISHES)
def test_coverage_close_to_80_percent(segment: str, service: str, name: str, ratio: float) -> None:
    rows = generate_history(segment, service, name, ratio)
    report = backtest(rows, q_star=Q_STAR, cost_stockout=6, cost_waste=3, seed="t")
    assert report.n_test == 36
    assert 0.6 <= report.coverage <= 0.95


def test_crepes_cost_less_than_the_chef_method(crepes) -> None:  # type: ignore[no-untyped-def]
    _, trained = crepes
    report = trained.report
    assert report.cost_model < report.cost_chef
    assert report.mae_model < report.mae_baseline


def test_importances_sum_to_one(crepes) -> None:  # type: ignore[no-untyped-def]
    _, trained = crepes
    assert sum(trained.importances.values()) == pytest.approx(1)


def test_needs_at_least_30_rows() -> None:
    rows = generate_history("hotel", "Petit-déjeuner", "Crêpes", 0.8)[: MIN_ROWS - 1]
    with pytest.raises(ValueError):
        train_dish(rows, q_star=Q_STAR, cost_stockout=6, cost_waste=3, seed="t")
