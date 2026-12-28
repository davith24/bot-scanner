"""Accepts an upload: limits, download into quarantine, hashing and queueing."""

import asyncio
from collections import Counter
from collections.abc import Awaitable, Callable
from pathlib import Path

from app.core.config import Settings
from app.core.exceptions import FileRejectedError
from app.core.logging import get_logger
from app.core.security import new_scan_id, sanitize_filename
from app.database.models import ScanJob
from app.database.repositories import jobs, users
from app.database.session import Database
from app.scanners.base import EngineResult
from app.scanners.reputation import ReputationClient
from app.services.file_service import Quarantine
from app.services.hash_service import sha256_file
from app.workers.queue import JobQueue

log = get_logger(__name__)
_PARALLEL_DOWNLOADS = 4

Downloader = Callable[[Path], Awaitable[None]]


class IntakeService:
    def __init__(
        self,
        settings: Settings,
        database: Database,
        quarantine: Quarantine,
        queue: JobQueue,
        reputation: ReputationClient | None = None,
    ) -> None:
        self._settings = settings
        self._database = database
        self._quarantine = quarantine
        self._queue = queue
        self._reputation = reputation
        # Uploads between acceptance and their database row, so that parallel
        # messages cannot slip past the limits.
        self._pending: Counter[int] = Counter()
        self._admission = asyncio.Lock()
        self._downloads = asyncio.Semaphore(_PARALLEL_DOWNLOADS)

    @property
    def limit_mb(self) -> int:
        return self._settings.effective_max_file_size // (1024 * 1024)

    def check_size(self, size: int | None) -> None:
        if size is not None and size > self._settings.effective_max_file_size:
            raise FileRejectedError("too_large", limit=self.limit_mb)

    async def admit(self, user_id: int, size: int | None) -> None:
        """Reserve a slot. Every successful call must be paired with ``release``."""
        self.check_size(size)
        async with self._admission:
            async with self._database.session() as session:
                active = await jobs.count_active(session, user_id) + self._pending[user_id]
                total = await jobs.count_active(session) + self._pending.total()
                today = await jobs.count_last_day(session, user_id) + self._pending[user_id]
            if today >= self._settings.daily_scan_quota:
                raise FileRejectedError("quota", limit=self._settings.daily_scan_quota)
            if active >= self._settings.max_pending_per_user:
                raise FileRejectedError("pending_limit", limit=self._settings.max_pending_per_user)
            if total >= self._settings.max_queue_size:
                raise FileRejectedError("queue_full")
            if self._quarantine.free_bytes() < 2 * (size or self._settings.effective_max_file_size):
                raise FileRejectedError("no_space")
            self._pending[user_id] += 1

    def release(self, user_id: int) -> None:
        self._pending[user_id] -= 1
        if self._pending[user_id] <= 0:
            del self._pending[user_id]

    async def submit(
        self,
        *,
        user_id: int,
        chat_id: int,
        message_id: int | None,
        filename: str | None,
        download: Downloader,
        on_downloaded: Callable[[], Awaitable[None]] | None = None,
    ) -> str:
        """Store and queue an admitted upload. Returns the scan ID."""
        storage_name, path = self._quarantine.reserve()
        try:
            async with self._downloads:
                try:
                    await download(path)
                except FileRejectedError:
                    raise
                except Exception as exc:
                    log.warning("download_failed", error=type(exc).__name__)
                    raise FileRejectedError("download_failed") from exc
            size = await asyncio.to_thread(lambda: path.stat().st_size)
            if size == 0:
                raise FileRejectedError("empty_file")
            self.check_size(size)  # the announced size is not trustworthy
            await asyncio.to_thread(path.chmod, 0o600)
            if on_downloaded is not None:
                await on_downloaded()
            digest = await sha256_file(path)
            external = await self._external_results(user_id, digest)
            job = ScanJob(
                scan_id=new_scan_id(),
                user_id=user_id,
                chat_id=chat_id,
                message_id=message_id,
                filename=sanitize_filename(filename),
                file_size=size,
                sha256=digest,
                storage_name=storage_name,
                external_results=[item.model_dump(mode="json") for item in external],
            )
            async with self._database.session() as session:
                await users.ensure_user(session, user_id)
                session.add(job)
        except BaseException:
            await asyncio.to_thread(self._quarantine.delete, storage_name)
            raise
        try:
            await self._queue.enqueue(job.id)
        except Exception as exc:
            log.error("enqueue_failed", scan_id=job.scan_id, error=type(exc).__name__)
            async with self._database.session() as session:
                await jobs.finish(session, job.id, "failed", "enqueue")
                await jobs.mark_notified(session, job.id)
                await jobs.clear_storage(session, job.id)
            await asyncio.to_thread(self._quarantine.delete, storage_name)
            raise FileRejectedError("enqueue_failed") from exc
        log.info("scan_queued", scan_id=job.scan_id, size=size)
        return job.scan_id

    async def _external_results(self, user_id: int, digest: str) -> list[EngineResult]:
        """Hash reputation, only when configured and enabled by this user."""
        if self._reputation is None:
            return []
        async with self._database.session() as session:
            preferences = await users.get_preferences(session, user_id)
        if not preferences.reputation_opt_in:
            return []
        return [await self._reputation.lookup(digest)]
