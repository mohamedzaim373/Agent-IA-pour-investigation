from datetime import date, time

from sqlalchemy import Boolean, Date, Float, ForeignKey, Integer, Time, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ServiceDay(Base):
    """One occurrence of a service on a given date, with its headcounts and model context."""

    __tablename__ = "service_days"
    __table_args__ = (UniqueConstraint("service_id", "date"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_id: Mapped[int] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), index=True
    )
    date: Mapped[date] = mapped_column(Date, index=True)
    expected: Mapped[int] = mapped_column(Integer, default=0)
    served: Mapped[int] = mapped_column(Integer, default=0)
    weather: Mapped[int] = mapped_column(Integer, default=0)  # 0 sun, 1 cloudy, 2 rain
    weekday: Mapped[int] = mapped_column(Integer)  # 0 Monday .. 6 Sunday
    season: Mapped[int] = mapped_column(Integer, default=1)  # 0 low, 1 mid, 2 high
    ramadan: Mapped[bool] = mapped_column(Boolean, default=False)
    group_share: Mapped[float] = mapped_column(Float, default=0.0)  # 0..1
    # Demo clock: when set, it replaces the real time of day for this service day.
    clock: Mapped[time | None] = mapped_column(Time, nullable=True)
