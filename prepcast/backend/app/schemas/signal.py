import re

from pydantic import BaseModel, Field, field_validator, model_validator

from app.models import SignalType

# Free text must never identify a client: refuse what looks like a phone number, an e-mail,
# a room number or a civility followed by a name.
_PERSONAL = [
    re.compile(r"\+?\d[\d .-]{7,}\d"),
    re.compile(r"\S+@\S+\.\S+"),
    re.compile(r"\b(chambre|ch\.|room)\s*n?°?\s*\d+", re.IGNORECASE),
    re.compile(
        r"\b(?:[Mm]\.|[Mm]r|[Mm]me|[Mm]lle|[Mm]onsieur|[Mm]adame|[Mm]ademoiselle|[Dd]r)\s+[A-ZÀ-Ý][a-zà-ÿ]+"
    ),
]


def contains_personal_data(text: str) -> bool:
    return any(p.search(text) for p in _PERSONAL)


class SignalCreate(BaseModel):
    type: SignalType
    amount: int = Field(ge=1, le=1000)
    note: str = Field(default="", max_length=120)

    @field_validator("note")
    @classmethod
    def no_personal_data(cls, value: str) -> str:
        value = value.strip()
        if contains_personal_data(value):
            raise ValueError(
                "La précision ne doit contenir aucun nom, téléphone, e-mail ni numéro de chambre."
            )
        return value

    @model_validator(mode="after")
    def percent_range(self) -> "SignalCreate":
        if self.type == SignalType.traffic_drop and self.amount > 100:
            raise ValueError("Une baisse de passage s'exprime en % (100 au plus).")
        return self


class SignalOut(BaseModel):
    id: int
    type: SignalType
    amount: int
    note: str
    at: str  # HH:MM, local time of the service
    cancelled_at: str | None
