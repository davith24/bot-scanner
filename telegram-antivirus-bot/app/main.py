"""Bot process: ``python -m app.main``.

With ``REDIS_URL`` set, scans run in separate worker processes. Without it the
bot scans in-process, which is meant for local development.
"""

import asyncio
import contextlib
import signal
import sys

from app.bot.application import ALLOWED_UPDATES, build_application, publish_commands
from app.bot.context import Services
from app.bot.notifier import Notifier
from app.core.config import Settings, get_settings
from app.core.exceptions import ConfigurationError
from app.core.logging import configure_logging, get_logger
from app.core.security import RateLimiter
from app.database.session import Database
from app.scanners.reputation import ReputationClient
from app.services.file_service import Quarantine
from app.services.intake_service import IntakeService
from app.services.scanning_service import ScanningService
from app.workers.maintenance import Maintenance, touch_heartbeat
from app.workers.queue import ArqQueue, InProcessQueue, JobQueue
from app.workers.scan_worker import ScanProcessor

log = get_logger(__name__)


async def _heartbeat(settings: Settings, database: Database) -> None:
    """Container health: the event loop runs and the database answers."""
    while True:
        try:
            await database.ping()
            await asyncio.to_thread(touch_heartbeat, settings.state_dir)
        except Exception as exc:
            log.warning("heartbeat_failed", error=type(exc).__name__)
        await asyncio.sleep(15)


async def run(settings: Settings, stop: asyncio.Event) -> None:
    settings.require_bot_token()
    if not settings.admin_user_ids:
        log.warning("no_administrators_configured")
    database = Database(settings.database_url.get_secret_value())
    quarantine = Quarantine(settings.quarantine_dir)
    quarantine.prepare()
    maintenance: Maintenance | None = None
    queue: JobQueue
    if settings.redis_url is not None:
        queue = await ArqQueue.connect(settings.redis_url.get_secret_value())
    else:
        log.warning("in_process_scanning", reason="REDIS_URL is not set")
        scanning = ScanningService(settings, quarantine)
        processor = ScanProcessor(settings, database, quarantine, scanning)
        queue = InProcessQueue(processor.process, settings.max_concurrent_scans)
        maintenance = Maintenance(settings, database, quarantine, scanning, queue)
        maintenance.start()
    reputation = ReputationClient(settings) if settings.reputation_enabled else None
    deps = Services(
        settings=settings,
        database=database,
        quarantine=quarantine,
        intake=IntakeService(settings, database, quarantine, queue, reputation),
        limiter=RateLimiter(settings.rate_limit_per_minute),
    )
    application = build_application(settings, deps)
    notifier = Notifier(application.bot, database)
    heartbeat = asyncio.create_task(_heartbeat(settings, database))
    try:
        async with application:
            await publish_commands(application)
            await application.start()
            if application.updater is None:
                raise ConfigurationError("the application has no updater")
            await application.updater.start_polling(allowed_updates=ALLOWED_UPDATES)
            notifier.start()
            log.info("bot_started", max_file_mb=deps.intake.limit_mb)
            await stop.wait()
            log.info("bot_stopping")
            await application.updater.stop()
            await notifier.stop()
            await application.stop()
    finally:
        heartbeat.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await heartbeat
        await notifier.stop()
        if maintenance is not None:
            await maintenance.stop()
        await queue.close()
        if reputation is not None:
            await reputation.close()
        await database.close()


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(name, stop.set)
    await run(settings, stop)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except ConfigurationError as error:
        sys.exit(f"Configuration error: {error}")
