from fastapi import APIRouter, BackgroundTasks, HTTPException, status
from sqlalchemy import func, select

from app.api.deps import NOT_FOUND, AnyRole, DbSession, Manager, establishment_ids
from app.core.config import get_settings
from app.core.security import hash_password
from app.models import Establishment, User
from app.models.settings import EstablishmentSettings
from app.schemas.establishment import EstablishmentOut
from app.schemas.settings import SettingsOut, SettingsUpdate
from app.schemas.user import UserCreate, UserOut, UserUpdate
from app.services import audit
from app.services.forecast_service import load_settings
from app.services.training import retrain_establishment

router = APIRouter(prefix="/establishments", tags=["establishments"])


@router.get("/mine", response_model=list[EstablishmentOut])
async def my_establishments(actor: AnyRole, db: DbSession) -> list[Establishment]:
    """Sites the user may switch between (several only for a multi-site direction)."""
    ids = await establishment_ids(db, actor.user)
    rows = await db.scalars(select(Establishment).where(Establishment.id.in_(ids)))
    return sorted(rows, key=lambda e: ids.index(e.id))


@router.get("/me", response_model=EstablishmentOut)
async def current_establishment(actor: AnyRole, db: DbSession) -> Establishment:
    establishment = await db.get(Establishment, actor.establishment_id)
    if establishment is None:
        raise NOT_FOUND
    return establishment


@router.get("/me/settings", response_model=SettingsOut)
async def get_settings_(actor: Manager, db: DbSession) -> EstablishmentSettings:
    row = await load_settings(db, actor.establishment_id)
    await db.commit()
    return row


@router.put("/me/settings", response_model=SettingsOut)
async def update_settings(
    payload: SettingsUpdate, actor: Manager, db: DbSession, background: BackgroundTasks
) -> EstablishmentSettings:
    row = await load_settings(db, actor.establishment_id)
    changed = (row.cost_stockout_mad, row.cost_waste_mad) != (
        payload.cost_stockout_mad,
        payload.cost_waste_mad,
    )
    row.cost_stockout_mad = payload.cost_stockout_mad
    row.cost_waste_mad = payload.cost_waste_mad
    await audit.record(
        db, actor, "settings.update", "establishment_settings", actor.establishment_id
    )
    await db.commit()
    if changed and get_settings().background_jobs:
        # q* = Cr / (Cr + Cs) changed: retrain every dish of the site in the background.
        background.add_task(retrain_establishment, actor.establishment_id)
    return row


@router.get("/me/users", response_model=list[UserOut])
async def list_users(actor: Manager, db: DbSession) -> list[User]:
    rows = await db.scalars(
        select(User).where(User.establishment_id == actor.establishment_id).order_by(User.id)
    )
    return list(rows)


@router.post("/me/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(payload: UserCreate, actor: Manager, db: DbSession) -> User:
    email = payload.email.lower()
    if await db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Cet e-mail est déjà utilisé."
        )
    new_user = User(
        establishment_id=actor.establishment_id,
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(new_user)
    await db.flush()
    await audit.record(db, actor, "user.create", "user", new_user.id)
    await db.commit()
    return new_user


@router.patch("/me/users/{user_id}", response_model=UserOut)
async def update_user(user_id: int, payload: UserUpdate, actor: Manager, db: DbSession) -> User:
    target = await db.scalar(
        select(User).where(User.id == user_id, User.establishment_id == actor.establishment_id)
    )
    if target is None:
        raise NOT_FOUND
    me = actor.user
    if target.id == me.id and (
        payload.is_active is False or (payload.role and payload.role != me.role)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vous ne pouvez pas retirer vos propres droits.",
        )
    if payload.role is not None:
        target.role = payload.role
    if payload.is_active is not None:
        target.is_active = payload.is_active
    await audit.record(db, actor, "user.update", "user", target.id)
    await db.commit()
    return target
