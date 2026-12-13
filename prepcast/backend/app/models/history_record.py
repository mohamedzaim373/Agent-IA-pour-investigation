from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models._mixins import utcnow


class HistoryRecord(Base):
    """One imported day of history for a dish (CSV import). Replaces the simulated history."""

    __tablename__ = "history_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dish_id: Mapped[int] = mapped_column(ForeignKey("dishes.id", ondelete="CASCADE"), index=True)
    position: Mapped[int] = mapped_column(Integer)  # chronological order in the file
    expected_clients: Mapped[int] = mapped_column(Integer)
    weekday: Mapped[int] = mapped_column(Integer)
    weather: Mapped[int] = mapped_column(Integer)
    season: Mapped[int] = mapped_column(Integer)
    ramadan: Mapped[int] = mapped_column(Integer)
    group_share: Mapped[float] = mapped_column(Float)
    pieces: Mapped[int] = mapped_column(Integer)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
