from pydantic import BaseModel, ConfigDict

from app.models import Segment


class EstablishmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    segment: Segment
    city: str
    plan_price_mad: int
