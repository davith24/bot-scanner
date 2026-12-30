"""Shows scan progress and delivers finished reports.

The worker has no Telegram access; it only updates the database. This loop
turns those updates into messages. Undelivered reports survive a restart
because ``notified_at`` is stored.
"""

import asyncio
import contextlib
import time
from datetime import timedelta
from html import escape

from telegram import Bot
from telegram.constants import ParseMode
from telegram.error import BadRequest, Forbidden, TelegramError

from app.bot import keyboards
from app.bot.report_text import progress_text, report_text, shorten
from app.bot.translations import t
from app.core.logging import get_logger
from app.database.models import ScanJob, SignatureUpdate, utcnow
from app.database.repositories import jobs, operations, users
from app.database.session import Database

log = get_logger(__name__)
GIVE_UP_AFTER = timedelta(hours=24)


class Notifier:
    def __init__(self, bot: Bot, database: Database, interval: float = 1.0) -> None:
        self._bot = bot
        self._database = database
        self._interval = interval
        self._shown: dict[int, str] = {}
        self._retry: dict[int, tuple[int, float]] = {}
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="notifier")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    async def _loop(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception:
                log.exception("notifier_failed")
                await asyncio.sleep(5)
            await asyncio.sleep(self._interval)

    async def tick(self) -> None:
        async with self._database.session() as session:
            pending = await jobs.unnotified(session)
            updates = await operations.finished_updates(session)
        active = {job.id for job in pending}
        for stale in [key for key in self._shown if key not in active]:
            del self._shown[stale]
        for stale in [key for key in self._retry if key not in active]:
            del self._retry[stale]
        for job in pending:
            if self._retry.get(job.id, (0, 0.0))[1] <= time.monotonic():
                await self._handle(job)
        for update in updates:
            await self._announce_update(update)

    async def _handle(self, job: ScanJob) -> None:
        finished = job.status in ("completed", "failed", "cancelled")
        try:
            if finished:
                await self._deliver(job)
            elif self._shown.get(job.id) != job.stage:
                await self._show_progress(job)
                self._shown[job.id] = job.stage
                return
            else:
                return
        except Forbidden:
            log.info("user_blocked_bot", scan_id=job.scan_id)
        except TelegramError as exc:
            attempts = self._retry.get(job.id, (0, 0.0))[0] + 1
            self._retry[job.id] = (attempts, time.monotonic() + min(60, 2**attempts))
            log.warning("delivery_failed", scan_id=job.scan_id, error=type(exc).__name__)
            if not finished or utcnow() - (job.finished_at or job.created_at) < GIVE_UP_AFTER:
                return
        if finished:
            async with self._database.session() as session:
                await jobs.mark_notified(session, job.id)

    async def _language(self, user_id: int) -> tuple[str, bool]:
        async with self._database.session() as session:
            preferences = await users.get_preferences(session, user_id)
        return preferences.language, preferences.detailed_reports

    async def _edit(self, job: ScanJob, text: str, *, cancellable: bool, language: str) -> None:
        if job.message_id is None:
            return
        try:
            await self._bot.edit_message_text(
                text,
                chat_id=job.chat_id,
                message_id=job.message_id,
                parse_mode=ParseMode.HTML,
                reply_markup=keyboards.cancel_scan(language, job.scan_id) if cancellable else None,
            )
        except BadRequest as exc:
            # The user may have deleted the message; the report still arrives.
            log.debug("progress_not_edited", reason=str(exc))

    async def _show_progress(self, job: ScanJob) -> None:
        language, _ = await self._language(job.user_id)
        text = progress_text(language, job.filename, job.stage)
        await self._edit(job, text, cancellable=True, language=language)

    async def _deliver(self, job: ScanJob) -> None:
        language, detailed = await self._language(job.user_id)
        name = escape(shorten(job.filename, 80))
        if job.status == "cancelled":
            text = t(language, "job_cancelled", name=name)
            await self._edit(job, text, cancellable=False, language=language)
            return
        report = None
        if job.status == "completed":
            async with self._database.session() as session:
                report = await jobs.report_for_user(session, job.user_id, job.scan_id)
        if report is None:
            known = ("file_missing", "stale", "internal")
            reason = job.error if job.error in known else "internal"
            text = t(language, "job_failed", name=name, reason=t(language, f"fail_{reason}"))
            await self._bot.send_message(job.chat_id, text, parse_mode=ParseMode.HTML)
            return
        await self._bot.send_message(
            job.chat_id,
            report_text(report, language, detailed=detailed),
            parse_mode=ParseMode.HTML,
            reply_markup=keyboards.report_actions(language, report.scan_id),
        )
        # Cosmetic; the report has been delivered, so failures must not repeat it.
        with contextlib.suppress(TelegramError):
            done = progress_text(language, job.filename, "done")
            await self._edit(job, done, cancellable=False, language=language)

    async def _announce_update(self, update: SignatureUpdate) -> None:
        if update.chat_id is None:
            return
        language, _ = await self._language(update.requested_by or 0)
        key = "update_ok" if update.status == "succeeded" else "update_failed"
        text = t(
            language,
            key,
            before=escape(update.version_before) or "?",
            after=escape(update.version_after) or "?",
            message=escape(update.message),
        )
        try:
            await self._bot.send_message(update.chat_id, text, parse_mode=ParseMode.HTML)
        except (Forbidden, BadRequest):
            log.info("update_notice_undeliverable")
        except TelegramError as exc:
            log.warning("delivery_failed", error=type(exc).__name__)
            return
        async with self._database.session() as session:
            row = await session.get(SignatureUpdate, update.id)
            if row is not None:
                row.notified_at = utcnow()
