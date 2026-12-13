"""Temporal backtest (rule 4.5): train on the first 80 % of days, test on the last 20 %,
against the historical mean and a realistic simulation of the chef's method."""

import math
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import time
from typing import Any

import numpy as np

from app.ml.synthetic import HistoryRow, make_rng
from app.ml.train_core import Q_HIGH, Q_LOW, Q_MID, fit_quantile
from app.services.newsvendor import decide

TRAIN_SHARE = 0.8
CHEF_MARGIN = 1.10
CHEF_MISSED_SIGNAL_SHARE = 0.35  # one day in three, a signal does not reach the chef
_NOON = time(12, 0)  # timing is irrelevant in a backtest


@dataclass
class BacktestDay:
    day: int
    expected: int
    actual: int
    median: int
    low: int
    high: int
    level: int
    chef: int


@dataclass
class BacktestReport:
    n_train: int
    n_test: int
    mae_model: float
    mae_baseline: float
    coverage: float
    waste_model: int
    short_model: int
    waste_chef: int
    short_chef: int
    cost_model: float
    cost_chef: float
    cost_gap_pct: float  # (model cost / chef cost - 1) * 100, negative = cheaper
    days: list[BacktestDay] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def chef_gap(rand: Callable[[], float]) -> float:
    """+U(0, 0.6) or -U(0, 0.4) on 35 % of days, 0 otherwise (same draw order as the platform)."""
    if rand() < CHEF_MISSED_SIGNAL_SHARE:
        return 0.6 * rand() if rand() < 0.5 else -0.4 * rand()
    return 0.0


def backtest(
    rows: Sequence[HistoryRow], *, q_star: float, cost_stockout: float, cost_waste: float, seed: str
) -> BacktestReport:
    cut = math.floor(len(rows) * TRAIN_SHARE)
    train, test = rows[:cut], rows[cut:]
    x_train = np.array([r.x for r in train])
    y_train = np.array([r.rate for r in train])
    models = {q: fit_quantile(x_train, y_train, q) for q in (Q_LOW, Q_HIGH, q_star, Q_MID)}
    x_test = np.array([r.x for r in test])
    preds = {q: m.predict(x_test) for q, m in models.items()}
    mean_rate = float(np.mean(y_train))
    rand = make_rng(f"chef|{seed}")

    days: list[BacktestDay] = []
    abs_model = abs_base = 0.0
    covered = waste_m = short_m = waste_c = short_c = 0
    for i, row in enumerate(test):
        att = row.expected_clients
        advice = decide(
            rate_low=float(preds[Q_LOW][i]),
            rate_high=float(preds[Q_HIGH][i]),
            rate_star=float(preds[q_star][i]),
            expected=att,
            stock=0,
            close_time=_NOON,
            prep_minutes=0,
            now=_NOON,
        )
        median = max(0.0, float(preds[Q_MID][i])) * att
        chef = math.ceil(mean_rate * CHEF_MARGIN * att * (1 + chef_gap(rand)))
        y = row.pieces
        abs_model += abs(median - y)
        abs_base += abs(mean_rate * att - y)
        covered += advice.low <= y <= advice.high
        waste_m += max(0, advice.level - y)
        short_m += max(0, y - advice.level)
        waste_c += max(0, chef - y)
        short_c += max(0, y - chef)
        days.append(
            BacktestDay(row.day, att, y, round(median), advice.low, advice.high, advice.level, chef)
        )

    n = len(test) or 1
    cost_m = cost_waste * waste_m + cost_stockout * short_m
    cost_c = cost_waste * waste_c + cost_stockout * short_c
    return BacktestReport(
        n_train=len(train),
        n_test=len(test),
        mae_model=abs_model / n,
        mae_baseline=abs_base / n,
        coverage=covered / n,
        waste_model=waste_m,
        short_model=short_m,
        waste_chef=waste_c,
        short_chef=short_c,
        cost_model=cost_m,
        cost_chef=cost_c,
        cost_gap_pct=(cost_m / cost_c - 1) * 100 if cost_c else 0.0,
        days=days,
    )
