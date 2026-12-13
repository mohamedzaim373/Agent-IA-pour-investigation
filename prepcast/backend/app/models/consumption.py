from sqlalchemy import ForeignKey, Integer, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Consumption(Base):
    """Observed outcome for a dish once a service is over (training history)."""

    __tablename__ = "consumptions"
    __table_args__ = (UniqueConstraint("service_day_id", "dish_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_day_id: Mapped[int] = mapped_column(
        ForeignKey("service_days.id", ondelete="CASCADE"), index=True
    )
    dish_id: Mapped[int] = mapped_column(ForeignKey("dishes.id", ondelete="CASCADE"), index=True)
    remaining_clients: Mapped[int] = mapped_column(Integer)
    pieces_consumed: Mapped[int] = mapped_column(Integer)
    leftovers: Mapped[int] = mapped_column(Integer, default=0)
    stockout_minutes: Mapped[int] = mapped_column(Integer, default=0)
