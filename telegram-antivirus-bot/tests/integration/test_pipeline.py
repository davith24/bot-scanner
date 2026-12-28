"""Intake, queue, worker, cache and retention against a real database."""

import asyncio
import json
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import func, select, update

from app.core.exceptions import FileRejectedError
from app.database.models import (
    Detection,
    EngineStatusRow,
    HashCache,
    ScanJob,
    ScannerResult,
    ScanReport,
    SignatureUpdate,
    utcnow,
)
from app.database.repositories import jobs, operations, users
from app.scanners.reputation import ReputationClient
from app.services.cleanup_service import CleanupService
from app.services.intake_service import IntakeService
from app.services.report_service import to_json
from app.workers import maintenance as maintenance_module
from app.workers.maintenance import Maintenance
from app.workers.queue import InProcessQueue
from tests.conftest import ADMIN, OTHER_USER, USER
from tests.fixtures import samples


class RecordingQueue:
    def __init__(self, error=None):
        self.jobs, self.error = [], error

    async def enqueue(self, job_id):
        if self.error:
            raise self.error
        self.jobs.append(job_id)

    async def close(self): ...


@pytest.fixture
def queue():
    return RecordingQueue()


@pytest.fixture
def intake(settings, database, quarantine, queue):
    return IntakeService(settings, database, quarantine, queue)


@pytest.fixture
def submit(intake):
    async def run(name, content, user=USER, service=None):
        async def download(path):
            path.write_bytes(content)

        service = service or intake
        await service.admit(user, len(content))
        try:
            return await service.submit(
                user_id=user, chat_id=user, message_id=1, filename=name, download=download
            )
        finally:
            service.release(user)

    return run


@pytest.fixture
def scan_upload(submit, queue, processor, database):
    async def run(name, content, user=USER, service=None):
        scan_id = await submit(name, content, user, service)
        await processor.process(queue.jobs[-1])
        async with database.session() as session:
            return await jobs.report_for_user(session, user, scan_id)

    return run


async def count(database, model):
    async with database.session() as session:
        return await session.scalar(select(func.count()).select_from(model))


async def test_upload_to_report(scan_upload, settings, database):
    report = await scan_upload("virus.com", samples.eicar())
    assert report.verdict == "malicious"
    assert report.signature_version == "28219"
    assert report.signature_date.year == 2026
    assert json.loads(to_json(report))["disclaimer"]
    assert await count(database, Detection) == 3  # two signatures and one warning
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_identical_file_reuses_the_result(scan_upload, clamd):
    first = await scan_upload("a.pdf", samples.pdf())
    scans = clamd.scans
    second = await scan_upload("b.pdf", samples.pdf(), user=OTHER_USER)
    assert clamd.scans == scans
    assert (first.from_cache, second.from_cache) == (False, True)
    assert second.filename == "b.pdf"
    assert second.scanned_at == first.scanned_at
    assert "a.pdf" not in second.model_dump_json()


async def test_cached_result_recomputes_filename_findings(scan_upload):
    await scan_upload("tool.exe", samples.minimal_pe())
    report = await scan_upload("invoice.pdf.exe", samples.minimal_pe())
    assert report.from_cache
    assert "FileType.DoubleExtension" in report.model_dump_json()


async def test_signature_update_invalidates_the_cache(scan_upload, clamd):
    await scan_upload("a.txt", b"same")
    clamd.version = "ClamAV 1.5.5/28220/Tue Dec 29 08:26:00 2026"
    report = await scan_upload("a.txt", b"same")
    assert not report.from_cache
    assert report.signature_version == "28220"


async def test_failed_scans_are_not_cached(scan_upload, clamd, database):
    await clamd.stop()
    assert (await scan_upload("a.txt", b"same")).verdict == "partial"
    assert await count(database, HashCache) == 0
    await clamd.start()
    report = await scan_upload("a.txt", b"same")
    assert (report.verdict, report.from_cache) == ("no_threats", False)


async def test_users_cannot_read_or_cancel_foreign_scans(submit, scan_upload, database):
    report = await scan_upload("mine.txt", b"x")
    pending = await submit("pending.txt", b"y")
    async with database.session() as session:
        assert await jobs.report_for_user(session, OTHER_USER, report.scan_id) is None
        assert await jobs.report_for_user(session, OTHER_USER) is None
        assert (await jobs.history(session, OTHER_USER, 0, 10))[1] == 0
        assert await jobs.cancel(session, OTHER_USER, pending) == 0
        assert await jobs.cancel(session, OTHER_USER) == 0
        assert await jobs.cancel(session, USER, pending) == 1


async def test_cancelled_job_is_not_scanned_and_its_file_is_removed(
    submit, queue, processor, database, clamd, settings
):
    await submit("a.txt", b"x")
    async with database.session() as session:
        await jobs.cancel(session, USER)
    await processor.process(queue.jobs[0])
    assert clamd.scans == 0
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_cancel_while_running(submit, queue, processor, database, clamd, settings):
    clamd.reply_delay = 3
    await submit("a.txt", b"x")
    task = asyncio.create_task(processor.process(queue.jobs[0]))
    cancelled = 0
    while not cancelled and not task.done():
        await asyncio.sleep(0.05)
        async with database.session() as session:
            if (await session.get(ScanJob, queue.jobs[0])).stage == "scanning":
                cancelled = await jobs.cancel(session, USER)
    await task
    assert cancelled, "the scan ended before it could be cancelled"
    async with database.session() as session:
        assert (await session.get(ScanJob, queue.jobs[0])).status == "cancelled"
        assert await jobs.report_for_user(session, USER) is None
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_missing_file_fails_cleanly(submit, queue, processor, database, settings):
    await submit("a.txt", b"x")
    for path in settings.quarantine_dir.iterdir():
        path.unlink()
    await processor.process(queue.jobs[0])
    async with database.session() as session:
        job = await session.get(ScanJob, queue.jobs[0])
    assert (job.status, job.error) == ("failed", "file_missing")


async def test_unexpected_error_fails_the_job_and_removes_the_file(
    submit, queue, processor, scanning, database, settings, monkeypatch
):
    async def explode(*_args):
        raise RuntimeError("bug")

    monkeypatch.setattr(scanning, "scan", explode)
    await submit("a.txt", b"x")
    await processor.process(queue.jobs[0])
    async with database.session() as session:
        assert (await session.get(ScanJob, queue.jobs[0])).status == "failed"
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_database_failure_during_scan_still_removes_the_file(
    submit, queue, processor, scanning, database, settings, monkeypatch
):
    await submit("a.txt", b"x")
    real, calls = database.session, 0

    def flaky():
        nonlocal calls
        calls += 1
        if calls > 1:
            raise ConnectionError("database is down")
        return real()

    monkeypatch.setattr(database, "session", flaky)
    await processor.process(queue.jobs[0])
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_concurrent_jobs_are_isolated(settings, database, quarantine, processor, submit):
    handled = InProcessQueue(processor.process, concurrency=4)
    service = IntakeService(settings, database, quarantine, handled)
    names = {f"{i}.txt": (samples.eicar() if i % 2 else b"file %d" % i) for i in range(6)}
    users_ = [USER, OTHER_USER]
    await asyncio.gather(
        *(submit(n, c, users_[i // 3], service) for i, (n, c) in enumerate(names.items()))
    )
    await handled.join()
    await handled.close()
    async with database.session() as session:
        rows = await session.execute(
            select(ScanJob.filename, ScanReport.verdict).join(ScanReport.job)
        )
        verdicts = dict(iter(rows))
    assert verdicts == {n: "malicious" if int(n[0]) % 2 else "no_threats" for n in names}
    assert list(settings.quarantine_dir.iterdir()) == []


# --- intake limits ----------------------------------------------------------


async def rejection(awaitable):
    with pytest.raises(FileRejectedError) as info:
        await awaitable
    return info.value.code


async def test_size_is_checked_before_and_after_download(intake, submit, settings):
    assert await rejection(intake.admit(USER, 21 * 1024 * 1024)) == "too_large"
    big = b"x" * (settings.effective_max_file_size + 1)

    async def download(path):
        path.write_bytes(big)

    call = intake.submit(user_id=USER, chat_id=USER, message_id=1, filename="a", download=download)
    assert await rejection(call) == "too_large"
    assert await rejection(submit("a.txt", b"")) == "empty_file"
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_parallel_uploads_cannot_exceed_the_pending_limit(intake, settings):
    results = await asyncio.gather(
        *(intake.admit(USER, 1) for _ in range(8)), return_exceptions=True
    )
    assert sum(r is None for r in results) == settings.max_pending_per_user
    for _ in range(settings.max_pending_per_user):
        intake.release(USER)
    await intake.admit(USER, 1)


async def test_quota_and_queue_limits(settings, database, quarantine, queue, submit):
    strict = IntakeService(
        settings.model_copy(update={"daily_scan_quota": 1}), database, quarantine, queue
    )
    await submit("a.txt", b"x")
    assert await rejection(strict.admit(USER, 1)) == "quota"
    small = IntakeService(
        settings.model_copy(update={"max_queue_size": 1}), database, quarantine, queue
    )
    assert await rejection(small.admit(OTHER_USER, 1)) == "queue_full"


async def test_download_and_queue_errors(settings, database, quarantine, submit, intake):
    async def broken(_path):
        raise OSError("network")

    call = intake.submit(user_id=USER, chat_id=USER, message_id=1, filename="a", download=broken)
    assert await rejection(call) == "download_failed"
    failing = IntakeService(settings, database, quarantine, RecordingQueue(ConnectionError()))
    assert await rejection(submit("a.txt", b"x", service=failing)) == "enqueue_failed"
    assert list(settings.quarantine_dir.iterdir()) == []


# --- reputation -------------------------------------------------------------


def reputation_client(settings, provider, handler):
    configured = settings.model_copy(
        update={
            "optional_reputation_provider": provider,
            "reputation_api_key": settings.telegram_bot_token,
        }
    )
    return ReputationClient(configured, transport=httpx.MockTransport(handler))


async def test_hash_lookup_requires_opt_in_and_sends_only_the_hash(
    settings, database, quarantine, queue, scan_upload
):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"query_status": "ok", "data": [{"signature": "Test"}]})

    client = reputation_client(settings, "malwarebazaar", handler)
    service = IntakeService(settings, database, quarantine, queue, client)
    report = await scan_upload("private-name.txt", b"content", service=service)
    assert not seen
    assert report.verdict == "no_threats"

    async with database.session() as session:
        await users.update_preferences(session, USER, reputation_opt_in=True)
    report = await scan_upload("private-name.txt", b"content", service=service)
    assert report.from_cache
    assert report.verdict == "malicious"
    body = seen[0].content.decode()
    assert report.sha256 in body
    assert "private-name" not in body
    assert "content" not in body

    # Another user without opt-in gets the cached scan but not the lookup result.
    other = await scan_upload("x.txt", b"content", user=OTHER_USER, service=service)
    assert other.verdict == "no_threats"
    assert all(r.engine != "reputation" for r in other.results)
    await client.close()


@pytest.mark.parametrize(
    ("response", "status"),
    [
        (httpx.Response(404), "completed"),
        (httpx.Response(429), "unavailable"),
        (httpx.Response(401), "unavailable"),
        (httpx.Response(200, json={"unexpected": 1}), "error"),
        (httpx.ReadTimeout("slow"), "timeout"),
        (httpx.ConnectError("down"), "unavailable"),
    ],
)
async def test_reputation_problems_do_not_change_the_verdict(settings, response, status):
    def handler(_request):
        if isinstance(response, Exception):
            raise response
        return response

    client = reputation_client(settings, "virustotal", handler)
    result = await client.lookup("0" * 64)
    assert result.status == status
    assert not result.findings
    if response.__class__ is httpx.Response and response.status_code == 429:
        assert (await client.lookup("0" * 64)).errors == ["provider rate limit reached; paused"]
    await client.close()


@pytest.mark.parametrize(("votes", "kind"), [(1, "warning"), (12, "heuristic")])
async def test_virustotal_votes_are_never_confirmed(settings, votes, kind):
    stats = {"malicious": votes, "undetected": 60}
    body = {"data": {"attributes": {"last_analysis_stats": stats}}}
    client = reputation_client(settings, "virustotal", lambda _r: httpx.Response(200, json=body))
    result = await client.lookup("0" * 64)
    assert [f.kind for f in result.findings] == [kind]
    await client.close()


# --- maintenance ------------------------------------------------------------


@pytest.fixture
def maintenance(settings, database, quarantine, scanning, queue):
    return Maintenance(settings, database, quarantine, scanning, queue)


async def test_retention_removes_everything(scan_upload, settings, database, quarantine):
    await scan_upload("a.zip", samples.zip_of({"e": samples.eicar()}))
    async with database.session() as session:
        await session.execute(update(ScanReport).values(expires_at=utcnow() - timedelta(days=1)))
    summary = await CleanupService(settings, database, quarantine).run()
    assert summary.expired_jobs == 1
    for model in (ScanJob, ScanReport, ScannerResult, Detection, HashCache):
        assert await count(database, model) == 0


async def test_stale_jobs_and_orphans_are_cleaned(submit, settings, database, quarantine):
    import os

    await submit("stuck.txt", b"x")
    keep_name, kept = quarantine.reserve()
    _, orphan = quarantine.reserve()
    foreign = settings.quarantine_dir / "not-ours.txt"
    foreign.write_text("x")
    for path in (orphan, foreign, *settings.quarantine_dir.iterdir()):
        os.utime(path, (1, 1))
    os.utime(kept)
    async with database.session() as session:
        await session.execute(
            update(ScanJob).values(status="running", started_at=utcnow() - timedelta(days=1))
        )
    summary = await CleanupService(settings, database, quarantine).run()
    assert summary.stale_jobs == 1
    assert {p.name for p in settings.quarantine_dir.iterdir()} == {keep_name, foreign.name}


async def test_lost_queue_entries_are_delivered_again(submit, queue, database, maintenance):
    await submit("a.txt", b"x")
    queue.jobs.clear()
    await maintenance.requeue_lost()
    assert queue.jobs == []
    async with database.session() as session:
        await session.execute(update(ScanJob).values(created_at=utcnow() - timedelta(minutes=5)))
    await maintenance.requeue_lost()
    assert len(queue.jobs) == 1


async def test_health_is_recorded_with_automatic_updates(maintenance, database, clamd, settings):
    clamd.version = "ClamAV 1.5.5/28000/Mon Jan 05 08:26:00 2026"
    await maintenance.check_health()
    async with database.session() as session:
        row = await session.get(EngineStatusRow, "clamav")
        assert "days old" in row.detail
    clamd.version = "ClamAV 1.5.5/28219/Mon Dec 28 08:26:00 2026"
    await maintenance.check_health()
    async with database.session() as session:
        change = (await session.scalars(select(SignatureUpdate))).one()
    assert (change.status, change.version_before, change.version_after) == (
        "automatic",
        "28000",
        "28219",
    )
    assert (settings.state_dir / "heartbeat").exists()


@pytest.mark.parametrize(("code", "status"), [("0", "succeeded"), ("17", "failed")])
async def test_requested_update_uses_the_control_directory(
    settings, database, quarantine, queue, tmp_path, clamd, code, status
):
    from app.services.scanning_service import ScanningService

    control = tmp_path / "control"
    control.mkdir()
    configured = settings.model_copy(update={"signature_control_dir": control})
    service = Maintenance(
        configured, database, quarantine, ScanningService(configured, quarantine), queue
    )
    async with database.session() as session:
        assert await operations.request_update(session, ADMIN, ADMIN) is not None
        assert await operations.request_update(session, ADMIN, ADMIN) is None

    async def updater():
        while not (control / "request").exists():
            await asyncio.sleep(0.05)
        request_id = (control / "request").read_text().strip()
        (control / "result").write_text(f"{request_id} {code} message text\n")

    await asyncio.gather(service.run_updates(), updater())
    async with database.session() as session:
        row = (await operations.finished_updates(session))[0]
    assert (row.status, row.message) == (status, "message text")
    assert clamd.reloads == (1 if code == "0" else 0)


async def test_update_without_answer_fails(
    settings, database, quarantine, queue, scanning, tmp_path, monkeypatch
):
    monkeypatch.setattr(maintenance_module, "UPDATE_TIMEOUT", 0.5)
    configured = settings.model_copy(update={"signature_control_dir": tmp_path})
    service = Maintenance(configured, database, quarantine, scanning, queue)
    async with database.session() as session:
        await operations.request_update(session, ADMIN, ADMIN)
    await service.run_updates()
    async with database.session() as session:
        assert (await operations.finished_updates(session))[0].status == "failed"


async def test_statistics(scan_upload, database, clamd):
    await scan_upload("a.txt", b"x")
    await scan_upload("a.txt", b"x")
    await clamd.stop()
    await scan_upload("b.txt", b"y")
    async with database.session() as session:
        stats = await operations.statistics(session)
    assert stats.last_day == 3
    assert stats.reused_last_week == 1
    assert stats.verdicts == {"no_threats": 2, "partial": 1}
    assert stats.engine_failures == {"clamav": 1}
