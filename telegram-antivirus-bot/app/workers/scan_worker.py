"""Processes one scan job from claim to stored report."""

import asyncio
import contextlib
import time

from app.core.config import Settings
from app.core.exceptions import ScanCancelledError
from app.core.logging import get_logger
from app.database.models import ScanJob
from app.database.repositories import jobs
from app.database.session import Database
from app.scanners.base import EngineResult, ScanObject, ScanRequest
from app.scanners.file_type import extension_of
from app.services import cache_service
from app.services.file_service import Quarantine
from app.services.report_service import ReportData, build_report, to_rows
from app.services.scanning_service import ScanningService, Stage
from app.services.verdict_service import decide

log = get_logger(__name__)


class ScanProcessor:
    def __init__(
        self,
        settings: Settings,
        database: Database,
        quarantine: Quarantine,
        scanning: ScanningService,
    ) -> None:
        self._settings = settings
        self._database = database
        self._quarantine = quarantine
        self._scanning = scanning

    async def process(self, job_id: int) -> None:
        async with self._database.session() as session:
            job = await jobs.claim(session, job_id)
        if job is None:
            await self._discard(job_id)
            return
        logger = log.bind(scan_id=job.scan_id)
        started = time.monotonic()
        try:
            await self._scan(job)
            logger.info("scan_finished", duration_ms=int((time.monotonic() - started) * 1000))
        except ScanCancelledError:
            logger.info("scan_cancelled")
        except FileNotFoundError:
            logger.warning("scan_file_missing")
            await self._fail(job_id, "file_missing")
        except asyncio.CancelledError:
            # Shutdown: leave the job as it is, the queue delivers it again.
            logger.warning("scan_interrupted")
            raise
        except Exception:
            logger.exception("scan_failed")
            await self._fail(job_id, "internal")
        await self._remove_file(job)

    async def _scan(self, job: ScanJob) -> None:
        if job.storage_name is None:
            raise FileNotFoundError
        path = self._quarantine.path_for(job.storage_name)
        if not await asyncio.to_thread(path.is_file):
            raise FileNotFoundError
        external = [EngineResult.model_validate(item) for item in job.external_results]
        started = time.monotonic()

        async def on_stage(stage: Stage) -> None:
            async with self._database.session() as session:
                if not await jobs.set_stage(session, job.id, stage.value):
                    raise ScanCancelledError

        health = await self._scanning.live_health()
        fingerprint = cache_service.fingerprint(self._settings, health)
        key = (
            cache_service.cache_key(job.sha256, extension_of(job.filename), fingerprint)
            if fingerprint
            else None
        )
        report = await self._reuse(job, key, external, started) if key else None
        if report is None:
            outcome = await self._scanning.scan(path, job.filename, external, on_stage)
            report = build_report(
                job=job,
                identity=outcome.identity,
                results=outcome.results,
                decision=outcome.decision,
                duration_ms=outcome.duration_ms,
            )
        await on_stage(Stage.REPORTING)
        clamav = next(h for h in health if h.engine == "clamav")
        async with self._database.session() as session:
            # Finishing first makes a concurrent cancellation win or lose as a whole.
            if not await jobs.finish(session, job.id, "completed"):
                raise ScanCancelledError
            row = to_rows(report, job, self._settings.report_retention_days)
            session.add(row)
            await session.flush()
            if (
                key
                and not report.from_cache
                and cache_service.is_cacheable(report.results)
                # The database may have been updated while the scan was running.
                and report.signature_version == clamav.signature_version
            ):
                await cache_service.store(
                    session, key, job.sha256, row.id, self._settings.cache_ttl
                )

    async def _reuse(
        self, job: ScanJob, key: str, external: list[EngineResult], started: float
    ) -> ReportData | None:
        """Build a report from cached engine results for the same content.

        Findings that depend on the filename or on another user's opt-in lookup
        are recomputed or dropped, never copied.
        """
        async with self._database.session() as session:
            cached = await cache_service.lookup(session, key)
        if cached is None:
            return None
        identity = cached.identity
        root = ScanObject(path=self._quarantine.path_for(job.storage_name or ""), identity=identity)
        type_result = await self._scanning.file_type.scan(
            ScanRequest(filename=job.filename, root=root, objects=[root], deadline=0)
        )
        results = [
            type_result if result.engine == type_result.engine else result
            for result in cached.results
            if result.engine != "reputation"
        ] + external
        return build_report(
            job=job,
            identity=identity,
            results=results,
            decision=decide(identity, results, self._settings.required_engines),
            duration_ms=int((time.monotonic() - started) * 1000),
            scanned_at=cached.scanned_at,
            from_cache=True,
        )

    async def _fail(self, job_id: int, error: str) -> None:
        # When the database is down the cleanup task marks the job later.
        with contextlib.suppress(Exception):
            async with self._database.session() as session:
                await jobs.finish(session, job_id, "failed", error)

    async def _discard(self, job_id: int) -> None:
        """Remove the file of a job that was cancelled before it started."""
        async with self._database.session() as session:
            job = await session.get(ScanJob, job_id)
        if job is not None:
            await self._remove_file(job)

    async def _remove_file(self, job: ScanJob) -> None:
        if job.storage_name is None:
            return
        await asyncio.to_thread(self._quarantine.delete, job.storage_name)
        with contextlib.suppress(Exception):
            async with self._database.session() as session:
                await jobs.clear_storage(session, job.id)
