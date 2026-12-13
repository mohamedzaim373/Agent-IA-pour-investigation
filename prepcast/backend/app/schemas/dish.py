from pydantic import BaseModel, ConfigDict, Field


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


class DishCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    ratio_per_client: float = Field(gt=0, le=10)
    unit_cost_mad: float = Field(ge=0, le=1000)
    prep_minutes: int = Field(ge=0, le=300)
    start_stock: int = Field(ge=0, le=10000)
    active: bool = True


class DishUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    ratio_per_client: float | None = Field(default=None, gt=0, le=10)
    unit_cost_mad: float | None = Field(default=None, ge=0, le=1000)
    prep_minutes: int | None = Field(default=None, ge=0, le=300)
    start_stock: int | None = Field(default=None, ge=0, le=10000)
    active: bool | None = None
