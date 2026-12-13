from sqlalchemy import Float, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

DEFAULT_COST_STOCKOUT_MAD = 6.0  # Cr: cost of one missing piece
DEFAULT_COST_WASTE_MAD = 3.0  # Cs: cost of one leftover piece


class EstablishmentSettings(Base):
    __tablename__ = "establishment_settings"

    establishment_id: Mapped[int] = mapped_column(
        ForeignKey("establishments.id", ondelete="CASCADE"), primary_key=True
    )
    cost_stockout_mad: Mapped[float] = mapped_column(Float, default=DEFAULT_COST_STOCKOUT_MAD)
    cost_waste_mad: Mapped[float] = mapped_column(Float, default=DEFAULT_COST_WASTE_MAD)
