import pytest

from app.services.attendance import SignalInput, expected_clients


def test_remaining_clients_without_signal() -> None:
    a = expected_clients(100, 60, [])
    assert (a.remaining, a.expected) == (40, 40)


def test_departure_signal_of_the_demo() -> None:
    a = expected_clients(100, 60, [SignalInput("departure", 30)])
    assert a.departures == 30 and a.expected == 10


def test_cancelled_signal_is_ignored() -> None:
    a = expected_clients(100, 60, [SignalInput("departure", 30, cancelled=True)])
    assert a.expected == 40 and a.departures == 0


def test_arrivals_and_traffic_drop() -> None:
    signals = [
        SignalInput("departure", 10),
        SignalInput("arrival", 6),
        SignalInput("traffic_drop", 25),
    ]
    a = expected_clients(80, 30, signals)
    # (50 - 10 + 6) * 0.75 = 34.5 -> 35 (half up)
    assert a.expected == 35 and a.traffic_drop_pct == 25


@pytest.mark.parametrize(
    ("planned", "served", "signals", "expected"),
    [
        (50, 70, [], 0),  # more served than planned
        (40, 10, [SignalInput("departure", 45)], 0),  # never negative
        (40, 0, [SignalInput("traffic_drop", 80), SignalInput("traffic_drop", 50)], 0),  # capped
        (120, 70, [SignalInput("traffic_drop", 20)], 40),  # café demo
    ],
)
def test_edge_cases(planned: int, served: int, signals: list[SignalInput], expected: int) -> None:
    assert expected_clients(planned, served, signals).expected == expected
