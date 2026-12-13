from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models._mixins import utcnow


class Decision(Base):
    """What the model advised and what the chef chose for a dish on a service day."""

    __tablename__ = "decisions"
    __table_args__ = (UniqueConstraint("service_day_id", "dish_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_day_id: Mapped[int] = mapped_column(
        ForeignKey("service_days.id", ondelete="CASCADE"), index=True
    )
    dish_id: Mapped[int] = mapped_column(ForeignKey("dishes.id", ondelete="CASCADE"))
    advised_qty: Mapped[int] = mapped_column(Integer)
    chef_qty: Mapped[int] = mapped_column(Integer)
    low: Mapped[int] = mapped_column(Integer)
    high: Mapped[int] = mapped_column(Integer)
    level: Mapped[int] = mapped_column(Integer)
    model_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("model_versions.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
