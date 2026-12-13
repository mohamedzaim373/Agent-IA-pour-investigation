from datetime import datetime
from enum import StrEnum

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models._mixins import utcnow


class SignalType(StrEnum):
    departure = "departure"
    arrival = "arrival"
    traffic_drop = "traffic_drop"


class Signal(Base):
    """An aggregated signal from the front of house. Totals only: never a client's identity."""

    __tablename__ = "signals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_day_id: Mapped[int] = mapped_column(
        ForeignKey("service_days.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[SignalType] = mapped_column(Enum(SignalType, native_enum=False, length=20))
    amount: Mapped[int] = mapped_column(Integer)  # clients, or % for traffic_drop
    note: Mapped[str] = mapped_column(String(120), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
