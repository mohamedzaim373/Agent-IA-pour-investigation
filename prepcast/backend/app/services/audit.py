from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, User


async def record(
    session: AsyncSession, user: User, action: str, entity: str, entity_id: int | None = None
) -> None:
    """Append an audit entry. The caller commits. Never pass personal data in action/entity."""
    session.add(
        AuditLog(
            establishment_id=user.establishment_id,
            user_id=user.id,
            action=action,
            entity=entity,
            entity_id=entity_id,
        )
    )
