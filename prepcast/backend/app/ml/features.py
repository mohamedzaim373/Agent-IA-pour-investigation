"""Model inputs. The order of FEATURES is the column order of every training matrix."""

from dataclasses import dataclass

FEATURES: list[str] = [
    "expected_clients",
    "weekend",
    "weather",
    "season",
    "ramadan",
    "group_share",
]

FEATURE_LABELS_FR: dict[str, str] = {
    "expected_clients": "Clients attendus",
    "weekend": "Week-end",
    "weather": "Météo",
    "season": "Saison",
    "ramadan": "Ramadan",
    "group_share": "Part de groupes",
}


@dataclass(frozen=True)
class Context:
    """Service context known before the last batch is launched."""

    weekday: int  # 0 Monday .. 6 Sunday
    weather: int  # 0 sun, 1 cloudy, 2 rain
    season: int  # 0 low, 1 mid, 2 high
    ramadan: bool
    group_share: float  # 0..1


def build_features(expected_clients: int, ctx: Context) -> list[float]:
    return [
        float(expected_clients),
        1.0 if ctx.weekday >= 5 else 0.0,
        float(ctx.weather),
        float(ctx.season),
        1.0 if ctx.ramadan else 0.0,
        float(ctx.group_share),
    ]
