from pydantic import BaseModel, Field


class TrainRequest(BaseModel):
    service_id: int | None = Field(default=None, description="Absent = every dish of the site")


class TrainOut(BaseModel):
    trained: int
    seconds: float


class ImportanceOut(BaseModel):
    feature: str
    label: str
    share: float


class ValidationPoint(BaseModel):
    day: int
    actual: int
    median: int
    low: int
    high: int


class ModelReportOut(BaseModel):
    dish_id: int
    dish_name: str
    source: str
    n_rows: int
    n_test: int
    seconds: float
    trained_at: str
    q_star: float
    cost_model: float
    cost_chef: float
    cost_gap_pct: float
    mae_model: float
    mae_baseline: float
    coverage: float
    waste_model: int
    short_model: int
    waste_chef: int
    short_chef: int
    importances: list[ImportanceOut]
    points: list[ValidationPoint]


class DishSummaryOut(BaseModel):
    dish_id: int
    name: str
    source: str
    mae_model: float
    coverage: float
    cost_gap_pct: float


class ImportErrorOut(BaseModel):
    line: int
    message: str


class ImportOut(BaseModel):
    lines: int
    valid: int
    retrained: list[str]
    too_few_rows: list[str]
    errors: list[ImportErrorOut]
