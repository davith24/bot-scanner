"""Retention: expired reports, cache entries, audit logs and stray files."""

from datetime import timedelta

from pydantic import BaseModel
from sqlalchemy import CursorResult, delete, select, update

from app.core.config import Settings
from app.core.logging import get_logger
from app.database.models import (
    AuditLog,
    HashCache,
    ScanJob,
    ScanReport,
    SignatureUpdate,
    utcnow,
)
from app.database.session import Database
from app.services.file_service import Quarantine

log = get_logger(__name__)


class CleanupSummary(BaseModel):
    expired_jobs: int = 0
    expired_cache: int = 0
    audit_entries: int = 0
    stale_jobs: int = 0
    orphan_files: int = 0


class CleanupService:
    def __init__(self, settings: Settings, database: Database, quarantine: Quarantine) -> None:
        self._settings = settings
        self._database = database
        self._quarantine = quarantine

    async def run(self) -> CleanupSummary:
        now = utcnow()
        summary = CleanupSummary()
        # A running scan is bounded by the scan timeout; anything much older
        # belongs to a worker that died.
        running_limit = now - timedelta(seconds=self._settings.scan_timeout_seconds * 3 + 60)
        queued_limit = now - timedelta(hours=6)
        async with self._database.session() as session:

            async def affected(statement: object) -> int:
                outcome = await session.execute(statement)  # type: ignore[call-overload]
                assert isinstance(outcome, CursorResult)  # noqa: S101
                return max(0, outcome.rowcount)

            summary.stale_jobs = await affected(
                update(ScanJob)
                .where(
                    ((ScanJob.status == "running") & (ScanJob.started_at < running_limit))
                    | ((ScanJob.status == "queued") & (ScanJob.created_at < queued_limit))
                )
                .values(status="failed", error="stale", finished_at=now)
                .execution_options(synchronize_session=False)
            )
            expired = select(ScanReport.job_id).where(ScanReport.expires_at < now)
            retention = now - timedelta(days=self._settings.report_retention_days)
            # Deleting a job cascades to its report, results, detections and cache entry.
            summary.expired_jobs = await affected(
                delete(ScanJob)
                .where(
                    ScanJob.id.in_(expired)
                    | (
                        (ScanJob.created_at < retention)
                        & ScanJob.status.in_(("failed", "cancelled"))
                    )
                )
                .execution_options(synchronize_session=False)
            )
            summary.expired_cache = await affected(
                delete(HashCache).where(HashCache.expires_at < now)
            )
            audit_limit = now - timedelta(days=self._settings.audit_retention_days)
            summary.audit_entries = await affected(
                delete(AuditLog).where(AuditLog.created_at < audit_limit)
            )
            await session.execute(
                delete(SignatureUpdate).where(SignatureUpdate.created_at < audit_limit)
            )
            in_use = set(
                await session.scalars(
                    select(ScanJob.storage_name).where(
                        ScanJob.storage_name.is_not(None),
                        ScanJob.status.in_(("queued", "running")),
                    )
                )
            )
        summary.orphan_files = self._quarantine.remove_orphans(
            {name for name in in_use if name},
            older_than_seconds=max(900, self._settings.scan_timeout_seconds * 3),
        )
        if any(summary.model_dump().values()):
            log.info("cleanup_finished", **summary.model_dump())
        return summary
