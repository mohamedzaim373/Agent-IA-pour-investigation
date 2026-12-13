from fastapi import APIRouter, HTTPException, status
from sqlalchemy import func, select

from app.api.deps import NOT_FOUND, AnyRole, DbSession, Manager
from app.core.security import hash_password
from app.models import Establishment, EstablishmentSettings, User
from app.schemas.establishment import EstablishmentOut
from app.schemas.settings import SettingsOut, SettingsUpdate
from app.schemas.user import UserCreate, UserOut, UserUpdate
from app.services import audit

router = APIRouter(prefix="/establishments", tags=["establishments"])


@router.get("/me", response_model=EstablishmentOut)
async def my_establishment(user: AnyRole, db: DbSession) -> Establishment:
    establishment = await db.get(Establishment, user.establishment_id)
    if establishment is None:
        raise NOT_FOUND
    return establishment


async def _settings(db: DbSession, establishment_id: int) -> EstablishmentSettings:
    row = await db.get(EstablishmentSettings, establishment_id)
    if row is None:
        row = EstablishmentSettings(establishment_id=establishment_id)
        db.add(row)
        await db.flush()
    return row


@router.get("/me/settings", response_model=SettingsOut)
async def get_settings_(user: Manager, db: DbSession) -> EstablishmentSettings:
    row = await _settings(db, user.establishment_id)
    await db.commit()
    return row


@router.put("/me/settings", response_model=SettingsOut)
async def update_settings(
    payload: SettingsUpdate, user: Manager, db: DbSession
) -> EstablishmentSettings:
    row = await _settings(db, user.establishment_id)
    row.cost_stockout_mad = payload.cost_stockout_mad
    row.cost_waste_mad = payload.cost_waste_mad
    await audit.record(db, user, "settings.update", "establishment_settings", user.establishment_id)
    await db.commit()
    return row


@router.get("/me/users", response_model=list[UserOut])
async def list_users(user: Manager, db: DbSession) -> list[User]:
    rows = await db.scalars(
        select(User).where(User.establishment_id == user.establishment_id).order_by(User.id)
    )
    return list(rows)


@router.post("/me/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(payload: UserCreate, user: Manager, db: DbSession) -> User:
    email = payload.email.lower()
    if await db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Cet e-mail est déjà utilisé."
        )
    new_user = User(
        establishment_id=user.establishment_id,
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(new_user)
    await db.flush()
    await audit.record(db, user, "user.create", "user", new_user.id)
    await db.commit()
    return new_user


@router.patch("/me/users/{user_id}", response_model=UserOut)
async def update_user(user_id: int, payload: UserUpdate, user: Manager, db: DbSession) -> User:
    target = await db.scalar(
        select(User).where(User.id == user_id, User.establishment_id == user.establishment_id)
    )
    if target is None:
        raise NOT_FOUND
    if target.id == user.id and (
        payload.is_active is False or (payload.role and payload.role != user.role)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vous ne pouvez pas retirer vos propres droits.",
        )
    if payload.role is not None:
        target.role = payload.role
    if payload.is_active is not None:
        target.is_active = payload.is_active
    await audit.record(db, user, "user.update", "user", target.id)
    await db.commit()
    return target
