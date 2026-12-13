from typing import Literal

from pydantic import BaseModel

from app.schemas.service_day import AttendanceOut


class DecisionOut(BaseModel):
    chef_qty: int
    advised_qty: int
    decided_at: str


class DishForecastOut(BaseModel):
    dish_id: int
    name: str
    prep_minutes: int
    unit_cost_mad: float
    stock: int
    model_available: bool
    low: int | None
    high: int | None
    level: int | None
    to_cook: int | None
    status: Literal["go", "late", "wait", "unavailable"]
    launch_before: str | None
    model_version_id: int | None
    decision: DecisionOut | None


class ForecastKpis(BaseModel):
    dishes_to_launch: int
    late: int
    total_pieces: int
    avoided_waste_mad: float


class ForecastOut(BaseModel):
    service_day_id: int
    now: str
    close_time: str
    minutes_to_close: int
    attendance: AttendanceOut
    kpis: ForecastKpis
    dishes: list[DishForecastOut]
