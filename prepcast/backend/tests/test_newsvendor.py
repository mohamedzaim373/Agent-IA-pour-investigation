from datetime import time

import pytest

from app.services.newsvendor import critical_ratio, decide, launch_deadline


def test_critical_ratio_default_costs() -> None:
    assert critical_ratio(6, 3) == pytest.approx(2 / 3)


def test_critical_ratio_rejects_non_positive_costs() -> None:
    with pytest.raises(ValueError):
        critical_ratio(0, 3)


def _decide(**overrides: object) -> object:
    params: dict[str, object] = {
        "rate_low": 0.7,
        "rate_high": 0.9,
        "rate_star": 0.85,
        "expected": 10,
        "stock": 6,
        "close_time": time(10, 0),
        "prep_minutes": 8,
        "now": time(9, 30),
    }
    params.update(overrides)
    return decide(**params)  # type: ignore[arg-type]


def test_range_level_and_quantity() -> None:
    a = _decide()
    assert (a.low, a.high, a.level, a.to_cook) == (7, 9, 9, 3)  # type: ignore[attr-defined]
    assert a.launch_before == time(9, 42) and a.status == "go"  # type: ignore[attr-defined]


def test_level_is_clamped_into_the_range() -> None:
    assert _decide(rate_star=2.0).level == 9  # type: ignore[attr-defined]
    assert _decide(rate_star=0.1).level == 7  # type: ignore[attr-defined]


def test_high_never_below_low() -> None:
    a = _decide(rate_low=0.9, rate_high=0.5)
    assert a.high == a.low  # type: ignore[attr-defined]


def test_nobody_expected_means_nothing_to_cook() -> None:
    a = _decide(expected=0)
    assert (a.level, a.to_cook, a.status) == (0, 0, "wait")  # type: ignore[attr-defined]


def test_stock_covers_the_level() -> None:
    assert _decide(stock=20).status == "wait"  # type: ignore[attr-defined]


def test_late_after_the_launch_deadline() -> None:
    assert _decide(now=time(9, 43)).status == "late"  # type: ignore[attr-defined]
    assert launch_deadline(time(22, 30), 40) == time(21, 40)
