from enum import StrEnum

from sqlalchemy import Enum, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Segment(StrEnum):
    hotel = "hotel"
    restaurant = "restaurant"
    cafe = "cafe"


# Monthly subscription per segment (DH), used by the report's net gain.
PLAN_PRICE_MAD: dict[Segment, int] = {
    Segment.cafe: 299,
    Segment.restaurant: 499,
    Segment.hotel: 999,
}


class Establishment(Base):
    __tablename__ = "establishments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    segment: Mapped[Segment] = mapped_column(Enum(Segment, native_enum=False, length=20))
    city: Mapped[str] = mapped_column(String(80))
    plan_price_mad: Mapped[int] = mapped_column(Integer)
