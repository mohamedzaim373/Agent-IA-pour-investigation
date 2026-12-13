from datetime import date

from pydantic import BaseModel, Field


class AttendanceOut(BaseModel):
    planned: int
    served: int
    remaining: int
    departures: int
    arrivals: int
    traffic_drop_pct: int
    expected: int


class ServiceDayOut(BaseModel):
    id: int
    service_id: int
    date: date
    expected: int
    served: int
    weather: int
    weekday: int
    season: int
    ramadan: bool
    group_share: float
    now: str
    open_time: str
    close_time: str
    minutes_to_close: int
    demo_clock: bool
    replay_running: bool
    attendance: AttendanceOut


class ServiceDayUpdate(BaseModel):
    """Headcounts and model context, entered by the front desk. Totals only."""

    expected: int | None = Field(default=None, ge=0, le=5000)
    served: int | None = Field(default=None, ge=0, le=5000)
    weather: int | None = Field(default=None, ge=0, le=2)
    weekday: int | None = Field(default=None, ge=0, le=6)
    season: int | None = Field(default=None, ge=0, le=2)
    ramadan: bool | None = None
    group_share: float | None = Field(default=None, ge=0, le=1)
