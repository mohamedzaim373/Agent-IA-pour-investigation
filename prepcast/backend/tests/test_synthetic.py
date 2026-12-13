"""The simulated history must be the one of the current platform, number for number."""

from collections import Counter

from app.ml.synthetic import generate_history, js_number, js_round, make_rng


def test_reference_rows_of_the_platform_generator() -> None:
    # Rows produced by the platform's JavaScript generator for the hotel breakfast crêpes.
    rows = generate_history("hotel", "Petit-déjeuner", "Crêpes", 0.8)
    as_list = [
        [r.expected_clients, r.weekend, r.weather, r.season, r.ramadan, r.group_share, r.pieces]
        for r in rows
    ]
    assert as_list[:3] == [
        [14, 0, 1, 0, 0, 0.44, 10],
        [34, 0, 0, 0, 0, 0.52, 22],
        [43, 0, 1, 0, 0, 0.36, 35],
    ]
    assert as_list[100] == [15, 0, 0, 1, 1, 0.2, 11]
    assert as_list[179] == [53, 0, 2, 2, 0, 0.46, 45]


def test_deterministic_and_180_days() -> None:
    a = generate_history("cafe", "Matin", "Croissants", 0.8)
    b = generate_history("cafe", "Matin", "Croissants", 0.8)
    assert a == b and len(a) == 180


def test_calendar_effects() -> None:
    rows = generate_history("restaurant", "Dîner", "Méchoui", 0.3)
    assert {r.season for r in rows[:60]} == {0} and {r.season for r in rows[120:]} == {2}
    assert [r.day for r in rows if r.ramadan] == list(range(95, 124))
    assert all(r.weekend == (r.weekday >= 5) for r in rows)
    assert all(3 <= r.expected_clients <= 60 for r in rows)
    assert all(0 <= r.group_share <= 0.3 for r in rows)


def test_weather_mix_is_about_62_23_15() -> None:
    counts: Counter[int] = Counter()
    for i in range(40):
        counts.update(r.weather for r in generate_history("hotel", "Dîner", f"Plat {i}", 0.5))
    total = sum(counts.values())
    assert abs(counts[0] / total - 0.62) < 0.03
    assert abs(counts[1] / total - 0.228) < 0.03
    assert abs(counts[2] / total - 0.152) < 0.03


def test_js_helpers() -> None:
    assert js_number(0.8) == "0.8" and js_number(1.0) == "1"
    assert js_round(2.5) == 3 and js_round(-0.5) == 0
    rand = make_rng("x")
    assert 0 <= rand() < 1
