"""Newsvendor rule: how much to cook for one dish, and by when (rules 4.3 and 4.4)."""

import math
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Literal

Status = Literal["go", "late", "wait"]
LAUNCH_MARGIN_MINUTES = 10


def critical_ratio(cost_stockout: float, cost_waste: float) -> float:
    """q* = Cr / (Cr + Cs): cook enough to cover demand in q* of the cases."""
    if cost_stockout <= 0 or cost_waste <= 0:
        raise ValueError("Cr et Cs doivent être strictement positifs.")
    return cost_stockout / (cost_stockout + cost_waste)


@dataclass(frozen=True)
class Advice:
    low: int
    high: int
    level: int
    stock: int
    to_cook: int
    launch_before: time
    status: Status


def launch_deadline(close_time: time, prep_minutes: int) -> time:
    anchor = datetime.combine(date(2000, 1, 2), close_time)
    return (anchor - timedelta(minutes=prep_minutes + LAUNCH_MARGIN_MINUTES)).time()


def decide(
    *,
    rate_low: float,
    rate_high: float,
    rate_star: float,
    expected: int,
    stock: int,
    close_time: time,
    prep_minutes: int,
    now: time,
) -> Advice:
    """Turn per-client quantile predictions into a range, a level and a quantity to cook.

    low   = floor(q10 * expected)
    high  = max(low, ceil(q90 * expected))
    level = clamp(ceil(q* * expected), low, high), 0 if nobody is expected
    to_cook = max(0, level - stock)
    """
    rate_low, rate_high, rate_star = (max(0.0, r) for r in (rate_low, rate_high, rate_star))
    low = math.floor(rate_low * expected + 1e-9)
    high = max(low, math.ceil(rate_high * expected - 1e-9))
    level = 0 if expected == 0 else min(max(math.ceil(rate_star * expected - 1e-9), low), high)
    to_cook = max(0, level - stock)
    deadline = launch_deadline(close_time, prep_minutes)
    status: Status = "wait" if to_cook == 0 else ("late" if now > deadline else "go")
    return Advice(low, high, level, stock, to_cook, deadline, status)
