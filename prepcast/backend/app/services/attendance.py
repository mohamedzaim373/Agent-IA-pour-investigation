"""Clients still expected for the rest of the service (rule 4.1)."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol


class SignalLike(Protocol):
    @property
    def type(self) -> str: ...
    @property
    def amount(self) -> int: ...
    @property
    def cancelled(self) -> bool: ...


@dataclass(frozen=True)
class SignalInput:
    type: str  # departure | arrival | traffic_drop
    amount: int
    cancelled: bool = False


@dataclass(frozen=True)
class Attendance:
    planned: int
    served: int
    remaining: int
    departures: int
    arrivals: int
    traffic_drop_pct: int
    expected: int


def expected_clients(planned: int, served: int, signals: Iterable[SignalLike]) -> Attendance:
    """attendus = max(0, round((remaining - dep + arr) * (1 - min(drop, 100) / 100)))

    Cancelled signals are ignored. Rounding is half-up, as on the current platform.
    """
    remaining = max(0, planned - served)
    dep = arr = drop = 0
    for signal in signals:
        if signal.cancelled:
            continue
        if signal.type == "departure":
            dep += signal.amount
        elif signal.type == "arrival":
            arr += signal.amount
        elif signal.type == "traffic_drop":
            drop += signal.amount
    raw = (remaining - dep + arr) * (1 - min(drop, 100) / 100)
    expected = max(0, int(raw + 0.5) if raw >= 0 else 0)
    return Attendance(planned, served, remaining, dep, arr, drop, expected)
