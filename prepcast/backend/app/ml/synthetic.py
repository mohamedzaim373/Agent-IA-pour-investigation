"""Deterministic simulated history (180 days) for one dish of one service of one establishment.

It reproduces, number for number, the generator of the current PrepCast platform (the web
demonstrator): same seed string, same pseudo-random generator (mulberry32), same draws in the
same order. A given (segment, service, dish, ratio) therefore always yields the same history.
"""

import math
from collections.abc import Callable
from dataclasses import dataclass

N_DAYS = 180
_MASK = 0xFFFFFFFF


def js_number(value: float) -> str:
    """Format a number the way JavaScript's String(n) does for the values used here."""
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def js_round(value: float) -> int:
    """Math.round: halves go up (towards +inf), unlike Python's banker's rounding."""
    return math.floor(value + 0.5)


def make_rng(seed: str) -> Callable[[], float]:
    """String hash then mulberry32, in uint32 arithmetic (identical to the JS version)."""
    a = 0
    for ch in seed:
        a = (a * 31 + ord(ch)) & _MASK

    def imul(x: int, y: int) -> int:
        return (x * y) & _MASK

    def next_float() -> float:
        nonlocal a
        a = (a + 0x6D2B79F5) & _MASK
        t = a
        t = imul(t ^ (t >> 15), t | 1)
        t = (t ^ ((t + imul(t ^ (t >> 7), t | 61)) & _MASK)) & _MASK
        return ((t ^ (t >> 14)) & _MASK) / 4294967296

    return next_float


def gauss(rand: Callable[[], float]) -> float:
    u = 0.0
    v = 0.0
    while not u:
        u = rand()
    while not v:
        v = rand()
    return math.sqrt(-2 * math.log(u)) * math.cos(2 * math.pi * v)


@dataclass(frozen=True)
class HistoryRow:
    day: int
    weekday: int
    expected_clients: int
    weekend: int
    weather: int
    season: int
    ramadan: int
    group_share: float
    pieces: int

    @property
    def x(self) -> list[float]:
        return [
            float(self.expected_clients),
            float(self.weekend),
            float(self.weather),
            float(self.season),
            float(self.ramadan),
            self.group_share,
        ]

    @property
    def rate(self) -> float:
        return self.pieces / self.expected_clients


def true_rate(segment: str, service_name: str, ratio: float, x: list[float]) -> float:
    """The 'true' effect of the context on pieces eaten per remaining client."""
    _, weekend, weather, season, ramadan, group_share = x
    r = ratio
    r *= 1.06 if weekend else 1
    if segment == "cafe":
        r *= 0.75 if weather == 2 else 0.92 if weather == 1 else 1
    elif segment == "hotel":
        r *= 1.05 if weather == 2 else 1
    else:
        r *= 0.9 if weather == 2 else 1
    r *= 1.04 if season == 2 else 0.96 if season == 0 else 1
    if ramadan:
        evening = "Dîner" in service_name or "Après-midi" in service_name
        r *= 1.1 if evening else (0.85 if segment == "hotel" else 0.6)
    if segment == "hotel":
        r *= 1 - 0.25 * (group_share - 0.3)
    return r


def seed_key(segment: str, service_name: str, dish_name: str, ratio: float) -> str:
    return f"{segment}|{service_name}|{dish_name}|{js_number(ratio)}"


def generate_history(
    segment: str, service_name: str, dish_name: str, ratio: float, days: int = N_DAYS
) -> list[HistoryRow]:
    rand = make_rng(seed_key(segment, service_name, dish_name, ratio))
    rows: list[HistoryRow] = []
    for d in range(days):
        weekday = d % 7
        weekend = 1 if weekday >= 5 else 0
        weather = 0 if rand() < 0.62 else (1 if rand() < 0.6 else 2)
        season = 0 if d < 60 else 1 if d < 120 else 2
        ramadan = 1 if 95 <= d < 124 else 0
        spread = 0.6 if segment == "hotel" else 0.3
        group_share = js_round(rand() * spread * 100) / 100
        expected = 3 + js_round(rand() * 57)
        x = [float(expected), weekend, weather, season, ramadan, group_share]
        rate = true_rate(segment, service_name, ratio, x)
        pieces = max(0, js_round(expected * rate * math.exp(0.1 * gauss(rand))))
        rows.append(
            HistoryRow(d, weekday, expected, weekend, weather, season, ramadan, group_share, pieces)
        )
    return rows
