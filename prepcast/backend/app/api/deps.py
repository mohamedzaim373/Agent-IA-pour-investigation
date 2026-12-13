"""Shared dependencies: DB session, current user, active establishment, role checks, scoping."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import TokenError, decode_token
from app.db.session import get_session
from app.models import Dish, Role, Service, ServiceDay, Signal, User, UserEstablishment

DbSession = Annotated[AsyncSession, Depends(get_session)]

_bearer = HTTPBearer(auto_error=False)

UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Session expirée ou invalide. Reconnectez-vous.",
    headers={"WWW-Authenticate": "Bearer"},
)
FORBIDDEN = HTTPException(
    status_code=status.HTTP_403_FORBIDDEN, detail="Accès refusé pour votre rôle."
)
NOT_FOUND = HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Introuvable.")


@dataclass(frozen=True)
class Actor:
    """The authenticated user and the establishment the request acts on."""

    user: User
    establishment_id: int

    @property
    def role(self) -> Role:
        return self.user.role


async def user_from_token(db: AsyncSession, token: str) -> User:
    try:
        payload = decode_token(token, "access")
        user_id = int(str(payload["sub"]))
    except (TokenError, KeyError, ValueError) as exc:
        raise UNAUTHENTICATED from exc
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise UNAUTHENTICATED
    return user


async def establishment_ids(db: AsyncSession, user: User) -> list[int]:
    """Establishments a user may act on: their own, plus extra sites for a direction user."""
    ids = [user.establishment_id]
    if user.role == Role.direction:
        extra = await db.scalars(
            select(UserEstablishment.establishment_id).where(UserEstablishment.user_id == user.id)
        )
        ids += [i for i in extra if i != user.establishment_id]
    return ids


async def resolve_actor(db: AsyncSession, user: User, requested: int | None) -> Actor:
    if requested is None or requested == user.establishment_id:
        return Actor(user, user.establishment_id)
    if requested in await establishment_ids(db, user):
        return Actor(user, requested)
    raise NOT_FOUND


async def get_actor(
    db: DbSession,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    x_establishment_id: Annotated[int | None, Header()] = None,
) -> Actor:
    if credentials is None:
        raise UNAUTHENTICATED
    user = await user_from_token(db, credentials.credentials)
    return await resolve_actor(db, user, x_establishment_id)


async def get_current_user(actor: Annotated[Actor, Depends(get_actor)]) -> User:
    return actor.user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*roles: Role) -> Callable[[Actor], Awaitable[Actor]]:
    """Dependency factory: let the request through only for the given roles."""

    async def checker(actor: Annotated[Actor, Depends(get_actor)]) -> Actor:
        if actor.role not in roles:
            raise FORBIDDEN
        return actor

    return checker


AnyRole = Annotated[Actor, Depends(require_role(Role.accueil, Role.cuisine, Role.direction))]
KitchenOrManager = Annotated[Actor, Depends(require_role(Role.cuisine, Role.direction))]
FrontOrManager = Annotated[Actor, Depends(require_role(Role.accueil, Role.direction))]
Manager = Annotated[Actor, Depends(require_role(Role.direction))]


# --- Tenant scoping: another establishment's ids answer 404, never 403, so they are not
# --- even confirmed to exist.


async def get_scoped_service(db: AsyncSession, actor: Actor, service_id: int) -> Service:
    service = await db.scalar(
        select(Service).where(
            Service.id == service_id, Service.establishment_id == actor.establishment_id
        )
    )
    if service is None:
        raise NOT_FOUND
    return service


async def get_scoped_service_day(
    db: AsyncSession, actor: Actor, service_day_id: int
) -> tuple[ServiceDay, Service]:
    row = (
        await db.execute(
            select(ServiceDay, Service)
            .join(Service, Service.id == ServiceDay.service_id)
            .where(
                ServiceDay.id == service_day_id,
                Service.establishment_id == actor.establishment_id,
            )
        )
    ).first()
    if row is None:
        raise NOT_FOUND
    return row[0], row[1]


async def get_scoped_dish(db: AsyncSession, actor: Actor, dish_id: int) -> tuple[Dish, Service]:
    row = (
        await db.execute(
            select(Dish, Service)
            .join(Service, Service.id == Dish.service_id)
            .where(Dish.id == dish_id, Service.establishment_id == actor.establishment_id)
        )
    ).first()
    if row is None:
        raise NOT_FOUND
    return row[0], row[1]


async def get_scoped_signal(db: AsyncSession, actor: Actor, signal_id: int) -> Signal:
    signal = await db.scalar(
        select(Signal)
        .join(ServiceDay, ServiceDay.id == Signal.service_day_id)
        .join(Service, Service.id == ServiceDay.service_id)
        .where(Signal.id == signal_id, Service.establishment_id == actor.establishment_id)
    )
    if signal is None:
        raise NOT_FOUND
    return signal
