"""Job queue abstraction: Redis (arq) in production, in-process for development."""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from typing import Protocol

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings

from app.core.logging import get_logger

log = get_logger(__name__)
SCAN_FUNCTION = "scan_job"
QUEUE_NAME = "scanner:jobs"


class JobQueue(Protocol):
    async def enqueue(self, job_id: int) -> None: ...

    async def close(self) -> None: ...


class ArqQueue:
    def __init__(self, pool: ArqRedis) -> None:
        self._pool = pool

    @classmethod
    async def connect(cls, url: str) -> "ArqQueue":
        return cls(await create_pool(RedisSettings.from_dsn(url), default_queue_name=QUEUE_NAME))

    async def enqueue(self, job_id: int) -> None:
        # The fixed job ID makes repeated delivery of the same scan harmless.
        await self._pool.enqueue_job(SCAN_FUNCTION, job_id, _job_id=f"scan-{job_id}")

    async def close(self) -> None:
        await self._pool.aclose()


class InProcessQueue:
    """Runs scans inside the bot process. Pending work is re-read from the database."""

    def __init__(self, handler: Callable[[int], Awaitable[None]], concurrency: int) -> None:
        self._handler = handler
        self._queue: asyncio.Queue[int] = asyncio.Queue()
        self._known: set[int] = set()
        self._tasks = [asyncio.create_task(self._run()) for _ in range(concurrency)]

    async def enqueue(self, job_id: int) -> None:
        if job_id not in self._known:
            self._known.add(job_id)
            self._queue.put_nowait(job_id)

    async def _run(self) -> None:
        while True:
            job_id = await self._queue.get()
            try:
                await self._handler(job_id)
            except Exception:
                log.exception("scan_job_crashed", job_id=job_id)
            finally:
                self._known.discard(job_id)
                self._queue.task_done()

    async def join(self) -> None:
        await self._queue.join()

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
