"""Periodic worker tasks: health, signature updates, cleanup and queue repair."""

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.logging import get_logger
from app.database.models import EngineStatusRow, SignatureUpdate, utcnow
from app.database.repositories import jobs, operations
from app.database.session import Database
from app.scanners.base import EngineHealth
from app.scanners.clamd_client import ClamdClient
from app.services.cleanup_service import CleanupService
from app.services.file_service import Quarantine
from app.services.scanning_service import ScanningService
from app.workers.queue import JobQueue

log = get_logger(__name__)

HEALTH_INTERVAL = 60.0
CLEANUP_INTERVAL = 3600.0
UPDATE_POLL_INTERVAL = 5.0
UPDATE_TIMEOUT = 600.0


class Maintenance:
    def __init__(
        self,
        settings: Settings,
        database: Database,
        quarantine: Quarantine,
        scanning: ScanningService,
        queue: JobQueue,
    ) -> None:
        self._settings = settings
        self._database = database
        self._scanning = scanning
        self._queue = queue
        self._cleanup = CleanupService(settings, database, quarantine)
        self._clamd = ClamdClient(
            settings.clamav_host, settings.clamav_port, settings.clamav_connect_timeout_seconds
        )
        self._tasks: list[asyncio.Task[None]] = []

    def start(self) -> None:
        for name, action, interval in (
            ("health", self.check_health, HEALTH_INTERVAL),
            ("cleanup", self.cleanup, CLEANUP_INTERVAL),
            ("requeue", self.requeue_lost, HEALTH_INTERVAL),
            ("signature-update", self.run_updates, UPDATE_POLL_INTERVAL),
        ):
            self._tasks.append(asyncio.create_task(self._every(name, action, interval), name=name))

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks.clear()

    @staticmethod
    async def _every(name: str, action: Callable[[], Awaitable[None]], interval: float) -> None:
        while True:
            try:
                await action()
            except Exception:
                log.exception("maintenance_task_failed", task=name)
            await asyncio.sleep(interval)

    async def cleanup(self) -> None:
        await self._cleanup.run()

    async def requeue_lost(self) -> None:
        """Deliver jobs again whose queue entry was lost, e.g. after a Redis reset."""
        async with self._database.session() as session:
            waiting = await jobs.queued_since(session, 120)
        for job_id in waiting:
            await self._queue.enqueue(job_id)

    async def check_health(self) -> None:
        health = await self._scanning.health()
        now = utcnow()
        for item in health:
            if not item.available:
                log.warning("engine_unavailable", engine=item.engine, detail=item.detail)
            elif item.signature_date and now - item.signature_date > timedelta(
                days=self._settings.signature_max_age_days
            ):
                age = (now - item.signature_date).days
                item.detail = f"signatures are {age} days old"
                log.warning("signatures_outdated", engine=item.engine, age_days=age)
        async with self._database.session() as session:
            clamav = next((h for h in health if h.engine == "clamav" and h.available), None)
            if clamav is not None:
                await self._note_automatic_update(session, clamav)
            await operations.save_health(session, health)
            await operations.save_health(session, [EngineHealth(engine="worker", available=True)])
        await asyncio.to_thread(touch_heartbeat, self._settings.state_dir)

    @staticmethod
    async def _note_automatic_update(session: AsyncSession, clamav: EngineHealth) -> None:
        previous = await session.scalar(
            select(EngineStatusRow.signature_version).where(EngineStatusRow.engine == "clamav")
        )
        recorded = await session.scalar(
            select(SignatureUpdate.id).where(
                SignatureUpdate.version_after == clamav.signature_version
            )
        )
        if previous and previous != clamav.signature_version and recorded is None:
            session.add(
                SignatureUpdate(
                    status="automatic",
                    version_before=previous,
                    version_after=clamav.signature_version,
                    finished_at=utcnow(),
                )
            )
            log.info("signatures_updated", version=clamav.signature_version)

    async def run_updates(self) -> None:
        """Handle one administrator request, if there is any."""
        async with self._database.session() as session:
            # Requests abandoned by a crashed worker must not block new ones.
            await session.execute(
                update(SignatureUpdate)
                .where(
                    SignatureUpdate.status == "running",
                    SignatureUpdate.created_at < utcnow() - timedelta(seconds=UPDATE_TIMEOUT * 2),
                )
                .values(status="failed", message="interrupted", finished_at=utcnow())
                .execution_options(synchronize_session=False)
            )
            request = await operations.next_update(session)
            if request is None:
                return
            request.status = "running"
        before = (await self._scanning.clamav.health()).signature_version
        try:
            message = await self._download_signatures(request.id)
            await self._clamd.reload()
            after = (await self._scanning.clamav.health()).signature_version
            status = "succeeded"
        except (AppError, OSError) as exc:
            status, message, after = "failed", str(exc), before
        async with self._database.session() as session:
            row = await session.get(SignatureUpdate, request.id)
            if row is not None:
                row.status, row.message = status, message[:255]
                row.version_before, row.version_after = before, after
                row.finished_at = utcnow()
        log.info("signature_update_finished", status=status, before=before, after=after)
        await self.check_health()

    async def _download_signatures(self, request_id: int) -> str:
        """Ask the updater container to run freshclam and wait for its answer.

        The worker has no internet access and cannot write signatures; it can
        only drop a request file that the updater polls for.
        """
        control = self._settings.signature_control_dir
        if control is None:
            return "no updater configured; reloaded the existing database"
        await asyncio.to_thread(_write_atomically, control / "request", f"{request_id}\n")
        deadline = time.monotonic() + UPDATE_TIMEOUT
        while time.monotonic() < deadline:
            await asyncio.sleep(1)
            try:
                text = await asyncio.to_thread((control / "result").read_text)
            except FileNotFoundError:
                continue
            answer_id, _, rest = text.strip().partition(" ")
            code, _, message = rest.partition(" ")
            if answer_id == str(request_id):
                if code != "0":
                    raise AppError(message or f"freshclam failed with exit code {code}")
                return message
        raise AppError("the signature updater did not answer")


def _write_atomically(path: Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(text)
    temporary.replace(path)


def touch_heartbeat(state_dir: Path) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "heartbeat").touch()
