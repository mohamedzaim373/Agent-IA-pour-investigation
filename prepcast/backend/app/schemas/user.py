from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import Role


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    role: Role
    is_active: bool


class UserCreate(BaseModel):
    email: EmailStr
    role: Role
    password: str = Field(min_length=10, max_length=200)


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
