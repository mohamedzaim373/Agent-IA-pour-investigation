"""Shared dependencies: DB session, current user, role checks and tenant scoping."""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import TokenError, decode_token
from app.db.session import get_session
from app.models import Role, Service, User

DbSession = Annotated[AsyncSession, Depends(get_session)]

_bearer = HTTPBearer(auto_error=False)

UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Session expirée ou invalide. Reconnectez-vous.",
    headers={"WWW-Authenticate": "Bearer"},
)


async def get_current_user(
    db: DbSession,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> User:
    if credentials is None:
        raise UNAUTHENTICATED
    try:
        payload = decode_token(credentials.credentials, "access")
        user_id = int(str(payload["sub"]))
    except (TokenError, KeyError, ValueError) as exc:
        raise UNAUTHENTICATED from exc
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise UNAUTHENTICATED
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*roles: Role) -> Callable[[User], Awaitable[User]]:
    """Dependency factory: let the request through only for the given roles."""

    async def checker(user: CurrentUser) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Accès refusé pour votre rôle.",
            )
        return user

    return checker


AnyRole = Annotated[User, Depends(require_role(Role.accueil, Role.cuisine, Role.direction))]
KitchenOrManager = Annotated[User, Depends(require_role(Role.cuisine, Role.direction))]
FrontOrManager = Annotated[User, Depends(require_role(Role.accueil, Role.direction))]
Manager = Annotated[User, Depends(require_role(Role.direction))]

NOT_FOUND = HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Introuvable.")


async def get_scoped_service(db: AsyncSession, user: User, service_id: int) -> Service:
    """Load a service only if it belongs to the user's establishment (404 otherwise, never 403,
    so that another tenant's ids are not even confirmed to exist)."""
    service = await db.scalar(
        select(Service).where(
            Service.id == service_id, Service.establishment_id == user.establishment_id
        )
    )
    if service is None:
        raise NOT_FOUND
    return service
