from typing import Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, User


class ActorLike(Protocol):
    @property
    def user(self) -> User: ...
    @property
    def establishment_id(self) -> int: ...


async def record(
    session: AsyncSession, actor: ActorLike, action: str, entity: str, entity_id: int | None = None
) -> None:
    """Append an audit entry. The caller commits. Never pass personal data in action/entity."""
    session.add(
        AuditLog(
            establishment_id=actor.establishment_id,
            user_id=actor.user.id,
            action=action,
            entity=entity,
            entity_id=entity_id,
        )
    )
