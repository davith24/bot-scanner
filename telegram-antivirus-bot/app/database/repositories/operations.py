"""Engine health, signature updates and aggregated statistics."""

from collections.abc import Sequence
from datetime import timedelta

from pydantic import BaseModel
from sqlalchemy import Row, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import (
    EngineStatusRow,
    ScanJob,
    ScannerResult,
    ScanReport,
    SignatureUpdate,
    User,
    utcnow,
)
from app.scanners.base import EngineHealth


async def save_health(session: AsyncSession, items: list[EngineHealth]) -> None:
    for item in items:
        await session.merge(
            EngineStatusRow(
                engine=item.engine,
                available=item.available,
                version=item.version[:128],
                signature_version=item.signature_version[:64],
                signature_date=item.signature_date,
                detail=item.detail[:255],
                checked_at=utcnow(),
            )
        )


async def load_health(session: AsyncSession) -> Sequence[EngineStatusRow]:
    return (await session.scalars(select(EngineStatusRow).order_by(EngineStatusRow.engine))).all()


async def request_update(
    session: AsyncSession, requested_by: int, chat_id: int
) -> SignatureUpdate | None:
    """Queue an update, or return None if one is already pending."""
    pending = await session.scalar(
        select(SignatureUpdate.id).where(SignatureUpdate.status.in_(("requested", "running")))
    )
    if pending is not None:
        return None
    update = SignatureUpdate(requested_by=requested_by, chat_id=chat_id)
    session.add(update)
    await session.flush()
    return update


async def next_update(session: AsyncSession) -> SignatureUpdate | None:
    query = (
        select(SignatureUpdate)
        .where(SignatureUpdate.status == "requested")
        .order_by(SignatureUpdate.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    row: SignatureUpdate | None = await session.scalar(query)
    return row


async def finished_updates(session: AsyncSession) -> Sequence[SignatureUpdate]:
    query = select(SignatureUpdate).where(
        SignatureUpdate.status.in_(("succeeded", "failed")),
        SignatureUpdate.notified_at.is_(None),
        SignatureUpdate.chat_id.is_not(None),
    )
    return (await session.scalars(query)).all()


class Statistics(BaseModel):
    users: int
    queued: int
    running: int
    last_day: int
    last_week: int
    failed_last_day: int
    reused_last_week: int
    verdicts: dict[str, int]
    engine_failures: dict[str, int]
    average_ms: int
    slowest_ms: int
    oldest_queued_seconds: int


def _counts(rows: Sequence[Row[str, int]]) -> dict[str, int]:
    return {row[0]: row[1] for row in rows}


async def statistics(session: AsyncSession) -> Statistics:
    now = utcnow()
    day, week = now - timedelta(days=1), now - timedelta(days=7)

    async def jobs(*conditions: object) -> int:
        query = select(func.count()).select_from(ScanJob).where(*conditions)  # type: ignore[arg-type]
        return await session.scalar(query) or 0

    verdicts = await session.execute(
        select(ScanReport.verdict, func.count())
        .where(ScanReport.created_at > week)
        .group_by(ScanReport.verdict)
    )
    failures = await session.execute(
        select(ScannerResult.engine, func.count())
        .join(ScanReport)
        .where(
            ScanReport.created_at > day,
            ScanReport.from_cache.is_(False),
            ScannerResult.status.in_(("unavailable", "timeout", "error")),
        )
        .group_by(ScannerResult.engine)
    )
    fresh = (ScanReport.created_at > week, ScanReport.from_cache.is_(False))
    average, slowest = (
        await session.execute(
            select(func.avg(ScanReport.duration_ms), func.max(ScanReport.duration_ms)).where(*fresh)
        )
    ).one()
    oldest = await session.scalar(
        select(func.min(ScanJob.created_at)).where(ScanJob.status == "queued")
    )
    return Statistics(
        users=await session.scalar(select(func.count()).select_from(User)) or 0,
        queued=await jobs(ScanJob.status == "queued"),
        running=await jobs(ScanJob.status == "running"),
        last_day=await jobs(ScanJob.created_at > day),
        last_week=await jobs(ScanJob.created_at > week),
        failed_last_day=await jobs(ScanJob.created_at > day, ScanJob.status == "failed"),
        reused_last_week=await session.scalar(
            select(func.count())
            .select_from(ScanReport)
            .where(ScanReport.created_at > week, ScanReport.from_cache.is_(True))
        )
        or 0,
        verdicts=_counts(verdicts.all()),
        engine_failures=_counts(failures.all()),
        average_ms=int(average or 0),
        slowest_ms=int(slowest or 0),
        oldest_queued_seconds=int((now - oldest).total_seconds()) if oldest else 0,
    )
