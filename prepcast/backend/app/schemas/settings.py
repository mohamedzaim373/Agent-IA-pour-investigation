from pydantic import BaseModel, ConfigDict, Field, computed_field


class SettingsOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cost_stockout_mad: float
    cost_waste_mad: float

    @computed_field  # type: ignore[prop-decorator]
    @property
    def critical_ratio(self) -> float:
        """q* = Cr / (Cr + Cs): the quantile the kitchen should cook up to."""
        return self.cost_stockout_mad / (self.cost_stockout_mad + self.cost_waste_mad)


class SettingsUpdate(BaseModel):
    cost_stockout_mad: float = Field(gt=0, le=1000)
    cost_waste_mad: float = Field(gt=0, le=1000)
