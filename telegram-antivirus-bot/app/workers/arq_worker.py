"""Scanning worker process: ``python -m app.workers.arq_worker``.

It has no Telegram token and needs no internet access. Results travel to the
bot through the database.
"""

import asyncio
from typing import Any

from arq.connections import RedisSettings
from arq.worker import Worker, func

from app.core.config import get_settings
from app.core.exceptions import ConfigurationError
from app.core.logging import configure_logging, get_logger
from app.database.session import Database
from app.services.file_service import Quarantine
from app.services.scanning_service import ScanningService
from app.workers.maintenance import Maintenance
from app.workers.queue import QUEUE_NAME, SCAN_FUNCTION, ArqQueue
from app.workers.scan_worker import ScanProcessor

log = get_logger(__name__)


async def scan_job(ctx: dict[str, Any], job_id: int) -> None:
    await ctx["processor"].process(job_id)


async def run() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    if settings.redis_url is None:
        raise ConfigurationError("REDIS_URL is required for the standalone worker")
    database = Database(settings.database_url.get_secret_value())
    quarantine = Quarantine(settings.quarantine_dir)
    quarantine.prepare()
    scanning = ScanningService(settings, quarantine)
    queue = await ArqQueue.connect(settings.redis_url.get_secret_value())
    maintenance = Maintenance(settings, database, quarantine, scanning, queue)
    maintenance.start()
    worker = Worker(
        functions=[
            func(
                scan_job,
                name=SCAN_FUNCTION,
                timeout=settings.scan_timeout_seconds * 2 + 60,
                keep_result=0,
                max_tries=2,
            )
        ],
        queue_name=QUEUE_NAME,
        redis_settings=RedisSettings.from_dsn(settings.redis_url.get_secret_value()),
        max_jobs=settings.max_concurrent_scans,
        ctx={"processor": ScanProcessor(settings, database, quarantine, scanning)},
        handle_signals=True,
    )
    log.info("worker_started", concurrency=settings.max_concurrent_scans)
    try:
        await worker.async_run()
    except asyncio.CancelledError:
        log.info("worker_stopping")
    finally:
        await maintenance.stop()
        await worker.close()
        await queue.close()
        await database.close()


if __name__ == "__main__":
    asyncio.run(run())
