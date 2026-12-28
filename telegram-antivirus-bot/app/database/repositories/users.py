"""Users, preferences and audit records."""

from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import Access
from app.database.models import AuditLog, ScanJob, User, UserPreferences, utcnow


async def get_access(session: AsyncSession, user_id: int) -> Access:
    value = await session.scalar(select(User.access).where(User.id == user_id))
    return Access(value) if value else Access.DEFAULT


async def _insert_if_missing(
    session: AsyncSession, model: type[User] | type[UserPreferences], **values: object
) -> None:
    """Insert a row unless a parallel update of the same new user was faster."""
    if session.get_bind().dialect.name == "sqlite":
        await session.execute(sqlite.insert(model).values(**values).on_conflict_do_nothing())
    else:
        await session.execute(postgresql.insert(model).values(**values).on_conflict_do_nothing())


async def ensure_user(session: AsyncSession, user_id: int) -> User:
    user = await session.get(User, user_id)
    if user is None:
        await _insert_if_missing(session, User, id=user_id)
        user = await session.get_one(User, user_id)
    elif utcnow() - user.last_seen_at > timedelta(minutes=5):
        user.last_seen_at = utcnow()
    return user


async def set_access(session: AsyncSession, user_id: int, access: Access) -> None:
    user = await ensure_user(session, user_id)
    user.access = access.value


async def ensure_preferences(
    session: AsyncSession, user_id: int, language: str = "en"
) -> UserPreferences:
    """Stored preferences, created on first contact."""
    preferences = await session.get(UserPreferences, user_id)
    if preferences is None:
        await ensure_user(session, user_id)
        await _insert_if_missing(session, UserPreferences, user_id=user_id, language=language)
        preferences = await session.get_one(UserPreferences, user_id)
    return preferences


async def get_preferences(session: AsyncSession, user_id: int) -> UserPreferences:
    """Stored preferences, or transient defaults for users without a row."""
    stored = await session.get(UserPreferences, user_id)
    return stored or UserPreferences(
        user_id=user_id, language="en", detailed_reports=True, reputation_opt_in=False
    )


async def update_preferences(
    session: AsyncSession, user_id: int, **changes: object
) -> UserPreferences:
    preferences = await ensure_preferences(session, user_id)
    for key, value in changes.items():
        setattr(preferences, key, value)
    await session.flush()
    return preferences


async def delete_history(session: AsyncSession, user_id: int) -> int:
    """Remove a user's finished scans with all reports. Active scans are kept."""
    ids = list(
        await session.scalars(
            select(ScanJob.id).where(
                ScanJob.user_id == user_id,
                ScanJob.status.in_(("completed", "failed", "cancelled")),
                ScanJob.notified_at.is_not(None),
            )
        )
    )
    if ids:
        await session.execute(
            delete(ScanJob)
            .where(ScanJob.user_id == user_id, ScanJob.id.in_(ids))
            .execution_options(synchronize_session=False)
        )
    return len(ids)


def audit(
    session: AsyncSession, actor_id: int | None, action: str, target: str = "", outcome: str = "ok"
) -> None:
    session.add(
        AuditLog(actor_id=actor_id, action=action[:64], target=target[:128], outcome=outcome[:32])
    )
