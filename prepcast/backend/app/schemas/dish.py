from pydantic import BaseModel, ConfigDict


class DishOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    service_id: int
    name: str
    ratio_per_client: float
    unit_cost_mad: float
    prep_minutes: int
    start_stock: int
    active: bool
