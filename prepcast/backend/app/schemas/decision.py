from pydantic import BaseModel, Field


class DecisionCreate(BaseModel):
    dish_id: int
    chef_qty: int | None = Field(default=None, ge=0, le=10000, description="Absent = validate")


class StockUpdate(BaseModel):
    quantity: int = Field(ge=0, le=10000)
