"""Demo scenario of each service, as on the current platform: headcounts, demo clock and the
signal that reaches the kitchen 18 minutes before the clock."""

from dataclasses import dataclass
from datetime import time

from app.models import Segment, SignalType


@dataclass(frozen=True)
class DemoEvent:
    type: SignalType
    amount: int
    note: str


@dataclass(frozen=True)
class DemoService:
    planned: int
    served: int
    clock: time


DEMO_EVENTS: dict[Segment, DemoEvent] = {
    Segment.hotel: DemoEvent(
        SignalType.departure, 30, "Groupe d'un tour-opérateur, départ en excursion à 09:40"
    ),
    Segment.restaurant: DemoEvent(SignalType.departure, 12, "Deux réservations de groupe annulées"),
    Segment.cafe: DemoEvent(SignalType.traffic_drop, 20, "Pluie annoncée : passage en baisse"),
}

# (segment, service name) -> headcounts and clock of the demo
DEMO_SERVICES: dict[tuple[Segment, str], DemoService] = {
    (Segment.hotel, "Petit-déjeuner"): DemoService(100, 60, time(9, 30)),
    (Segment.hotel, "Déjeuner"): DemoService(90, 55, time(14, 15)),
    (Segment.hotel, "Dîner"): DemoService(110, 70, time(21, 45)),
    (Segment.restaurant, "Déjeuner"): DemoService(80, 35, time(13, 45)),
    (Segment.restaurant, "Dîner"): DemoService(70, 30, time(21, 30)),
    (Segment.cafe, "Matin"): DemoService(120, 70, time(9, 45)),
    (Segment.cafe, "Après-midi"): DemoService(90, 50, time(17, 30)),
}

SIGNAL_LEAD_MINUTES = 18  # the demo signal arrives 18 min before the demo clock
REPLAY_MINUTES = 40  # "Rejouer le service" plays the last 40 minutes
REPLAY_TICK_SECONDS = 0.28


def demo_weather(segment: Segment, *, replay_start: bool = False) -> int:
    """Café: rain on the demo day (cloudy at the start of a replay); sun elsewhere."""
    if segment != Segment.cafe:
        return 0
    return 1 if replay_start else 2


def demo_group_share(segment: Segment) -> float:
    return 0.30 if segment == Segment.hotel else 0.10
