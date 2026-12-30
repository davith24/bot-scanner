"""Commands, uploads, access control and delivery through the real PTB stack."""

import json

import pytest
from sqlalchemy import select, update
from telegram.error import Forbidden, NetworkError

from app.bot import application as application_module
from app.bot.context import Services
from app.bot.middleware import access
from app.bot.notifier import Notifier
from app.core.security import RateLimiter
from app.database.models import AuditLog, ScanJob, SignatureUpdate, User, UserPreferences, utcnow
from app.database.repositories import jobs
from app.services.intake_service import IntakeService
from app.workers.maintenance import Maintenance
from app.workers.queue import InProcessQueue
from tests.conftest import ADMIN, OTHER_USER, STRANGER, USER
from tests.fixtures import samples
from tests.fixtures.telegram import Client, RecordingRequest


class Bot:
    """Bot, worker and notifier wired together as in app.main."""

    def __init__(self, client, request, notifier, queue, database, deps):
        self.client, self.request, self.notifier = client, request, notifier
        self.queue, self.database, self.deps = queue, database, deps

    async def settle(self):
        await self.queue.join()
        await self.notifier.tick()

    async def scan(self, user, name, content):
        await self.client.file(user, name, content)
        await self.settle()
        async with self.database.session() as session:
            return await jobs.report_for_user(session, user)

    def last(self):
        return self.request.texts()[-1]


@pytest.fixture
def make_bot(settings, database, quarantine, processor, monkeypatch):
    async def build(**overrides):
        configured = settings.model_copy(update=overrides)
        queue = InProcessQueue(processor.process, 2)
        deps = Services(
            settings=configured,
            database=database,
            quarantine=quarantine,
            intake=IntakeService(configured, database, quarantine, queue),
            limiter=RateLimiter(configured.rate_limit_per_minute),
        )
        request = RecordingRequest()
        real = application_module.ApplicationBuilder

        def builder():
            return real().request(request).get_updates_request(RecordingRequest())

        monkeypatch.setattr(application_module, "ApplicationBuilder", PatchedBuilder(builder))
        application = application_module.build_application(configured, deps)
        await application.initialize()
        built.append((application, queue))
        client = Client(application, request)
        return Bot(client, request, Notifier(application.bot, database), queue, database, deps)

    built = []
    monkeypatch.setattr(access, "_notices", RateLimiter(100))
    return build, built


class PatchedBuilder:
    """ApplicationBuilder without the options that conflict with a custom request."""

    def __init__(self, factory):
        self._builder = factory()

    def __call__(self):
        return self

    def __getattr__(self, name):
        def call(*args):
            if name not in ("connect_timeout", "read_timeout", "write_timeout"):
                result = getattr(self._builder, name)(*args)
                if name == "build":
                    return result
            return self

        return call


@pytest.fixture
async def bot(make_bot):
    build, built = make_bot
    yield await build()
    for application, queue in built:
        await queue.close()
        await application.shutdown()


# --- access control -----------------------------------------------------------


@pytest.mark.parametrize("command", ["/start", "/scan", "/history", "/admin", "hello"])
async def test_strangers_are_refused(bot, command):
    await bot.client.text(STRANGER, command)
    assert len(bot.request.sent()) == 1
    assert str(STRANGER) in bot.last()
    async with bot.database.session() as session:
        assert await session.get(User, STRANGER) is None
        entry = (await session.scalars(select(AuditLog))).one()
    assert (entry.actor_id, entry.outcome) == (STRANGER, "denied")


async def test_stranger_upload_is_not_downloaded(bot, settings):
    await bot.client.file(STRANGER, "a.txt", b"x")
    assert not bot.request.sent("getFile")
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_guard_failure_blocks_the_update(bot, monkeypatch):
    """A broken access check must not let the update reach the handlers."""

    def broken():
        raise ConnectionError("database is down")

    monkeypatch.setattr(bot.deps.database, "session", broken)
    await bot.client.text(ADMIN, "/help")
    assert bot.request.texts() == ["⚠️ Something went wrong. Please try again later."]


async def test_groups_are_ignored(bot):
    await bot.client.text(USER, "/start", chat="group")
    assert bot.request.sent() == []


@pytest.mark.parametrize("command", ["/admin", "/health", "/stats", "/update"])
async def test_admin_commands_need_admin_rights(bot, command):
    await bot.client.text(USER, command)
    assert "administrators" in bot.last()
    async with bot.database.session() as session:
        assert (await session.scalars(select(AuditLog))).one().outcome == "denied"
        assert (await session.scalars(select(SignatureUpdate))).all() == []


async def test_admin_buttons_need_admin_rights(bot):
    await bot.client.press(USER, "adm:update")
    async with bot.database.session() as session:
        assert (await session.scalars(select(SignatureUpdate))).all() == []


async def test_admin_can_grant_and_revoke_access(bot):
    await bot.client.text(ADMIN, f"/admin allow {STRANGER}")
    await bot.client.text(STRANGER, "/start")
    assert "File scanner" in bot.last()
    await bot.client.text(ADMIN, f"/admin block {STRANGER}")
    await bot.client.text(STRANGER, "/start")
    assert "do not have access" in bot.last()
    await bot.client.text(ADMIN, f"/admin block {ADMIN}")
    assert "configuration" in bot.last()
    for bad in (
        "/admin allow",
        "/admin allow abc",
        "/admin drop 5",
        "/admin allow 99999999999999999",
    ):
        await bot.client.text(ADMIN, bad)
        assert "Usage" in bot.last()


async def test_rate_limit(make_bot):
    build, built = make_bot
    limited = await build(rate_limit_per_minute=2)
    for _ in range(4):
        await limited.client.text(USER, "/help")
    assert sum("Commands" in text for text in limited.request.texts()) == 2
    assert sum("Too many" in text for text in limited.request.texts()) == 2
    for application, queue in built:
        await queue.close()
        await application.shutdown()


# --- scanning -----------------------------------------------------------------


async def test_upload_progress_and_report(bot, settings):
    report = await bot.scan(USER, "test <b>.com", samples.eicar())
    text = bot.request.sent()[-1]["text"]
    assert "MALICIOUS" in text
    assert "Eicar-Test-Signature" in text
    assert "test &lt;b&gt;.com" in text
    assert report.sha256 in text
    assert "does not guarantee" in text
    edits = [d["text"] for d in bot.request.sent("editMessageText")]
    assert "Download completed" in edits[0]
    assert "Report created" in edits[-1]
    assert not any("%" in text for text in edits)
    assert list(settings.quarantine_dir.iterdir()) == []
    before = len(bot.request.calls)
    await bot.notifier.tick()
    assert len(bot.request.calls) == before  # delivered once


async def test_scan_by_reply_and_prompt(bot):
    await bot.client.text(USER, "/scan")
    assert "Send the file" in bot.last()
    await bot.client.file(USER, "a.txt", b"x", reply_command="/scan")
    await bot.settle()
    assert "NO THREATS DETECTED" in bot.request.sent()[-1]["text"]
    await bot.client.text(USER, "https://example.com/file.exe")
    assert "not scanned" in bot.last()


async def test_announced_and_actual_size_limits(bot):
    await bot.client.file(USER, "a.bin", b"x", size=21 * 1024 * 1024)
    assert "too large" in bot.last()
    assert not bot.request.sent("getFile")
    await bot.client.file(USER, "b.bin", b"x" * (20 * 1024 * 1024 + 1), size=5)
    assert "too large" in bot.last()


async def test_telegram_download_failure(bot, settings):
    bot.request.failures["getFile"] = [NetworkError("down")]
    await bot.client.file(USER, "a.txt", b"x")
    assert "could not be downloaded" in bot.last()
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_delivery_is_retried_after_network_errors(bot, monkeypatch):
    await bot.client.file(USER, "a.txt", b"x")
    await bot.queue.join()
    bot.request.failures["sendMessage"] = [NetworkError("down")]
    await bot.notifier.tick()
    assert "NO THREATS" not in "".join(bot.request.texts()[1:])
    bot.notifier._retry.clear()
    await bot.notifier.tick()
    assert "NO THREATS DETECTED" in "".join(bot.request.texts())


async def test_blocked_bot_stops_delivery(bot):
    await bot.client.file(USER, "a.txt", b"x")
    await bot.queue.join()
    bot.request.failures["sendMessage"] = [Forbidden("blocked")]
    await bot.notifier.tick()
    async with bot.database.session() as session:
        assert (await session.scalars(select(ScanJob))).one().notified_at is not None


async def test_failed_job_is_reported(bot):
    await bot.scan(USER, "a.txt", b"x")
    async with bot.database.session() as session:
        await session.execute(
            update(ScanJob).values(
                status="failed", error="stale", notified_at=None, finished_at=utcnow()
            )
        )
    await bot.notifier.tick()
    assert "Scan failed" in bot.last()
    assert "not</b> checked" in bot.last()


async def test_cancel_and_status(bot, monkeypatch):
    async def never(_job_id): ...

    monkeypatch.setattr(bot.queue, "enqueue", never)
    await bot.client.text(USER, "/status")
    assert "No scans" in bot.last()
    await bot.client.file(USER, "a.txt", b"x")
    await bot.client.text(USER, "/status")
    assert "a.txt" in bot.last()
    await bot.client.text(OTHER_USER, "/cancel")
    assert "nothing to cancel" in bot.last()
    await bot.client.text(USER, "/cancel")
    assert "Cancelled 1" in bot.last()
    await bot.notifier.tick()
    assert "Scan cancelled" in bot.last()


# --- reports ------------------------------------------------------------------


async def test_report_history_and_downloads(bot):
    report = await bot.scan(USER, "a.zip", samples.nested_zip(2, samples.eicar()))
    await bot.client.text(USER, "/history")
    keyboard = json.loads(json.dumps(bot.request.sent()[-1]["reply_markup"]))
    assert f"rep:{report.scan_id}" in str(keyboard)
    await bot.client.text(USER, f"/report {report.scan_id.lower()}")
    assert "leaf.txt" in bot.last()
    await bot.client.press(USER, f"json:{report.scan_id}")
    await bot.client.press(USER, f"pdf:{report.scan_id}")
    documents = bot.request.sent("sendDocument")
    contents = [next(iter(d["_files"].values()))[1] for d in documents]
    assert json.loads(contents[0])["verdict"] == "malicious"
    assert contents[1].startswith(b"%PDF-")


async def test_foreign_reports_are_not_reachable(bot):
    report = await bot.scan(USER, "a.txt", b"x")
    await bot.client.text(OTHER_USER, f"/report {report.scan_id}")
    assert "not found" in bot.last()
    for action in ("rep", "json", "pdf"):
        await bot.client.press(OTHER_USER, f"{action}:{report.scan_id}")
        assert "not found" in bot.last()
    assert not bot.request.sent("sendDocument")


@pytest.mark.parametrize("data", ["", "x", "rep:", "rep:../../x", "nope:1", "hist:-1", "lang:xx"])
async def test_malformed_callbacks_are_harmless(bot, data):
    await bot.client.press(USER, data)
    assert "went wrong" not in "".join(bot.request.texts())


# --- preferences ----------------------------------------------------------------


async def test_language_selection(bot):
    await bot.client.text(USER, "/start", lang="km")
    assert "កម្មវិធីស្កេន" in bot.last()
    await bot.client.press(USER, "lang:en")
    await bot.client.text(USER, "/help", lang="km")
    assert "Commands" in bot.last()
    await bot.client.press(USER, "lang:km", rows=2)
    await bot.scan(USER, "a.com", samples.eicar())
    assert "មានមេរោគ (MALICIOUS)" in bot.request.sent()[-1]["text"]


async def test_settings_and_consent(make_bot):
    build, built = make_bot
    bot = await build(optional_reputation_provider="malwarebazaar")

    async def preferences():
        async with bot.database.session() as session:
            return await session.get(UserPreferences, USER)

    await bot.client.text(USER, "/settings")
    await bot.client.press(USER, "set:detail")
    assert not (await preferences()).detailed_reports
    await bot.client.press(USER, "set:rep")
    assert "MalwareBazaar" in bot.last()
    assert not (await preferences()).reputation_opt_in  # nothing before consent
    await bot.client.press(USER, "set:rep-yes")
    assert (await preferences()).reputation_opt_in
    await bot.client.press(USER, "set:rep")
    assert not (await preferences()).reputation_opt_in
    await bot.client.text(USER, "/privacy")
    assert "MalwareBazaar" in bot.last()
    for application, queue in built:
        await queue.close()
        await application.shutdown()


async def test_users_can_delete_their_history(bot):
    await bot.scan(USER, "mine.txt", b"x")
    await bot.scan(OTHER_USER, "other.txt", b"y")
    await bot.client.press(USER, "del:ask")
    await bot.client.press(USER, "del:no")
    await bot.client.press(USER, "del:yes")
    assert "Deleted 1" in bot.last()
    async with bot.database.session() as session:
        assert (await session.scalars(select(ScanJob.filename))).all() == ["other.txt"]


# --- administration ---------------------------------------------------------------


async def test_admin_views(bot, settings, quarantine, scanning):
    await bot.client.text(ADMIN, "/health")
    assert "No status yet" in bot.last()
    await bot.scan(ADMIN, "a.com", samples.eicar())
    maintenance = Maintenance(settings, bot.database, quarantine, scanning, bot.queue)
    await maintenance.check_health()
    await bot.client.text(ADMIN, "/admin")
    assert "6 of 6" in bot.last()
    assert "28219 (2026-12-28)" in bot.last()
    await bot.client.press(ADMIN, "adm:health")
    assert "1.5.5" in bot.last()
    await bot.client.press(ADMIN, "adm:stats")
    assert "MALICIOUS: 1" in bot.last()
    await bot.client.text(ADMIN, "/update")
    await bot.client.text(ADMIN, "/update")
    assert "already running" in bot.last()
    await maintenance.run_updates()
    await bot.notifier.tick()
    assert "version 28219" in bot.last()
    await bot.notifier.tick()
    async with bot.database.session() as session:
        assert (await session.scalars(select(SignatureUpdate))).one().notified_at is not None


async def test_handler_errors_are_reported_without_details(bot, monkeypatch):
    async def broken(*_args, **_kwargs):
        raise RuntimeError("internal detail")

    monkeypatch.setattr(jobs, "history", broken)
    await bot.client.text(USER, "/history")
    assert bot.last() == "⚠️ Something went wrong. Please try again later."
