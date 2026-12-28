"""Scan jobs and user-scoped report access.

Every function that serves a user takes ``user_id`` and filters by it, so one
user can never read or cancel another user's scans.
"""

from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import CursorResult, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database.models import ScanJob, ScanReport, utcnow
from app.services.report_service import ReportData, load_report

ACTIVE = ("queued", "running")


async def count_active(session: AsyncSession, user_id: int | None = None) -> int:
    query = select(func.count()).select_from(ScanJob).where(ScanJob.status.in_(ACTIVE))
    if user_id is not None:
        query = query.where(ScanJob.user_id == user_id)
    return await session.scalar(query) or 0


async def count_last_day(session: AsyncSession, user_id: int) -> int:
    query = (
        select(func.count())
        .select_from(ScanJob)
        .where(ScanJob.user_id == user_id, ScanJob.created_at > utcnow() - timedelta(days=1))
    )
    return await session.scalar(query) or 0


async def active_jobs(session: AsyncSession, user_id: int) -> Sequence[ScanJob]:
    query = (
        select(ScanJob)
        .where(ScanJob.user_id == user_id, ScanJob.status.in_(ACTIVE))
        .order_by(ScanJob.id)
    )
    return (await session.scalars(query)).all()


async def cancel(session: AsyncSession, user_id: int, scan_id: str | None = None) -> int:
    """Cancel one or all active scans of a user. The worker notices and cleans up."""
    statement = update(ScanJob).where(ScanJob.user_id == user_id, ScanJob.status.in_(ACTIVE))
    if scan_id is not None:
        statement = statement.where(ScanJob.scan_id == scan_id)
    outcome = await session.execute(
        statement.values(status="cancelled", finished_at=utcnow()).execution_options(
            synchronize_session=False
        )
    )
    assert isinstance(outcome, CursorResult)  # noqa: S101
    return max(0, outcome.rowcount)


async def claim(session: AsyncSession, job_id: int) -> ScanJob | None:
    """Mark a job as running. Returns None if it was cancelled or already finished.

    ``running`` is accepted because the queue redelivers jobs of a crashed worker.
    """
    outcome = await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id, ScanJob.status.in_(ACTIVE))
        .values(status="running", started_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    assert isinstance(outcome, CursorResult)  # noqa: S101
    if outcome.rowcount != 1:
        return None
    return await session.get(ScanJob, job_id)


async def set_stage(session: AsyncSession, job_id: int, stage: str) -> bool:
    """Record progress. Returns False if the job was cancelled meanwhile."""
    outcome = await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id, ScanJob.status == "running")
        .values(stage=stage)
        .execution_options(synchronize_session=False)
    )
    assert isinstance(outcome, CursorResult)  # noqa: S101
    return outcome.rowcount == 1


async def finish(session: AsyncSession, job_id: int, status: str, error: str | None = None) -> bool:
    outcome = await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id, ScanJob.status.in_(ACTIVE))
        .values(status=status, stage="done", error=error, finished_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    assert isinstance(outcome, CursorResult)  # noqa: S101
    return outcome.rowcount == 1


async def clear_storage(session: AsyncSession, job_id: int) -> None:
    await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id)
        .values(storage_name=None)
        .execution_options(synchronize_session=False)
    )


async def queued_since(session: AsyncSession, seconds: float) -> Sequence[int]:
    limit = utcnow() - timedelta(seconds=seconds)
    query = select(ScanJob.id).where(ScanJob.status == "queued", ScanJob.created_at <= limit)
    return (await session.scalars(query.order_by(ScanJob.id))).all()


async def unnotified(session: AsyncSession) -> Sequence[ScanJob]:
    """Jobs whose latest state may still have to be shown to the user."""
    query = select(ScanJob).where(ScanJob.notified_at.is_(None)).order_by(ScanJob.id).limit(200)
    return (await session.scalars(query)).all()


async def mark_notified(session: AsyncSession, job_id: int) -> None:
    await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id)
        .values(notified_at=utcnow())
        .execution_options(synchronize_session=False)
    )


async def report_for_user(
    session: AsyncSession, user_id: int, scan_id: str | None = None
) -> ReportData | None:
    conditions = [ScanReport.user_id == user_id, ScanReport.expires_at > utcnow()]
    if scan_id is not None:
        conditions.append(ScanJob.scan_id == scan_id)
    return await load_report(session, *conditions)


async def history(
    session: AsyncSession, user_id: int, offset: int, limit: int
) -> tuple[Sequence[ScanReport], int]:
    conditions = (ScanReport.user_id == user_id, ScanReport.expires_at > utcnow())
    total = await session.scalar(select(func.count()).select_from(ScanReport).where(*conditions))
    rows = await session.scalars(
        select(ScanReport)
        .where(*conditions)
        .order_by(ScanReport.id.desc())
        .offset(offset)
        .limit(limit)
        .options(selectinload(ScanReport.job))
    )
    return rows.all(), total or 0
