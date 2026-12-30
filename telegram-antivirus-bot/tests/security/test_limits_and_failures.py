"""Resource limits, engine failures and isolation."""

import asyncio
import sys
import time

import pytest

from app.core.exceptions import EngineTimeoutError, SandboxError
from app.scanners import isolation
from app.scanners.base import EngineStatus, LimitCode
from app.scanners.isolation import SandboxOptions, SandboxRequest, run_sandboxed
from app.services.scanning_service import ScanningService
from app.services.verdict_service import Coverage, Verdict
from tests.fixtures import samples


@pytest.fixture
def scan_with(settings, quarantine, tmp_path):
    async def run(content, name="a.zip", **overrides):
        service = ScanningService(settings.model_copy(update=overrides), quarantine)
        path = tmp_path / "sample"
        path.write_bytes(content)
        return await service.scan(path, name)

    return run


def limits(outcome):
    return {item.code for r in outcome.results for item in r.limitations}


@pytest.mark.parametrize(
    ("content", "overrides", "code"),
    [
        (samples.nested_zip(5), {"max_archive_depth": 2}, LimitCode.DEPTH),
        (
            samples.zip_of({f"{i}.txt": "x" for i in range(20)}),
            {"max_archive_entries": 5},
            LimitCode.ENTRIES,
        ),
        (samples.zip_of({"z": bytes(3_000_000)}), {"max_decompressed_size_mb": 1}, LimitCode.SIZE),
        (samples.zip_of({"z": bytes(30_000_000)}), {}, LimitCode.RATIO),
    ],
    ids=["depth", "entries", "size", "ratio"],
)
async def test_archive_limits_make_the_result_partial(scan_with, content, overrides, code):
    outcome = await scan_with(content, **overrides)
    assert code in limits(outcome)
    assert outcome.decision.verdict is Verdict.PARTIAL


async def test_limits_apply_across_nested_archives(scan_with):
    bomb = samples.zip_of({f"{i}.zip": samples.zip_of({"z": bytes(700_000)}) for i in range(3)})
    outcome = await scan_with(bomb, max_decompressed_size_mb=1)
    assert LimitCode.SIZE in limits(outcome)


async def test_work_directories_are_removed(scan_with, quarantine, settings):
    await scan_with(samples.nested_zip(3))
    await scan_with(samples.zip_of({"z": bytes(3_000_000)}), max_decompressed_size_mb=1)
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_clamav_down_is_never_clean(scan_with, clamd):
    await clamd.stop()
    outcome = await scan_with(b"harmless", "a.txt")
    assert outcome.decision.verdict is Verdict.PARTIAL
    assert outcome.decision.reasons == ["engine_failed:clamav"]


async def test_all_signature_engines_down_is_a_failure(scan_with, clamd, tmp_path):
    await clamd.stop()
    outcome = await scan_with(b"harmless", "a.txt", rules_dir=tmp_path / "missing")
    assert outcome.decision.verdict is Verdict.FAILED
    assert outcome.decision.coverage is Coverage.NONE


async def test_detection_survives_failure_of_other_engines(scan_with, clamd):
    await clamd.stop()
    outcome = await scan_with(samples.eicar(), "e.com")
    assert outcome.decision.verdict is Verdict.MALICIOUS


async def test_clamav_timeout(scan_with, clamd):
    service_timeout = 25  # leaves YARA enough time on a busy machine
    original = clamd._stream

    async def slow(reader):
        await original(reader)
        await asyncio.sleep(90)
        return "stream: OK"

    clamd._stream = slow
    started = time.monotonic()
    outcome = await scan_with(b"harmless", "a.txt", scan_timeout_seconds=service_timeout)
    assert time.monotonic() - started < service_timeout + 5
    clamav = next(r for r in outcome.results if r.engine == "clamav")
    assert clamav.status is EngineStatus.TIMEOUT
    assert outcome.decision.verdict is Verdict.PARTIAL


async def test_clamav_error_and_limits_are_not_clean(scan_with, clamd):
    clamd.replies = {
        b"error": "stream: Can't allocate memory ERROR",
        b"limit": "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
        b"locked": "stream: Heuristics.Encrypted.PDF FOUND",
        b"pua": "stream: PUA.Win.Tool.Test-1 FOUND",
    }
    assert (await scan_with(b"error", "a.txt")).decision.verdict is Verdict.PARTIAL
    assert LimitCode.ENGINE_LIMIT in limits(await scan_with(b"limit", "a.txt"))
    assert LimitCode.ENCRYPTED in limits(await scan_with(b"locked", "a.txt"))
    assert (await scan_with(b"pua", "a.txt")).decision.verdict is Verdict.SUSPICIOUS


async def test_clamav_stream_limit(scan_with, clamd):
    clamd.stream_limit = 1000
    outcome = await scan_with(b"x" * 500_000, "a.txt")
    assert LimitCode.SIZE in limits(outcome)
    assert outcome.decision.verdict is Verdict.PARTIAL


# --- sandbox ----------------------------------------------------------------


@pytest.fixture
def child(monkeypatch, tmp_path):
    """Replace the sandbox program with a snippet, keeping the real launcher."""

    def install(code: str) -> None:
        script = tmp_path / "child.py"
        script.write_text(code)
        real = asyncio.create_subprocess_exec

        async def spawn(*_args, **kwargs):
            return await real(sys.executable, str(script), **kwargs)

        monkeypatch.setattr(isolation.asyncio, "create_subprocess_exec", spawn)

    return install


async def test_hanging_child_is_killed(child):
    child("import time; time.sleep(60)")
    started = time.monotonic()
    with pytest.raises(EngineTimeoutError):
        await run_sandboxed(SandboxRequest(task="versions"), timeout=1.5)
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    "code",
    [
        "import os, signal; os.kill(os.getpid(), signal.SIGSEGV)",
        "raise SystemExit(3)",
        "print('not json')",
        "import sys; sys.stdout.write('x' * 20_000_000)",
    ],
    ids=["crash", "exit-code", "garbage", "flood"],
)
async def test_misbehaving_child_is_an_error(child, code):
    child(code)
    with pytest.raises(SandboxError):
        await run_sandboxed(SandboxRequest(task="versions"), timeout=30)


async def test_child_does_not_see_credentials(child, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "secret-value")
    monkeypatch.setenv("DATABASE_URL", "secret-value")
    child(
        "import json, os; ok = 'secret-value' not in str(dict(os.environ));"
        "print(json.dumps({'versions': {'clean': str(ok)}}))"
    )
    response = await run_sandboxed(SandboxRequest(task="versions"), timeout=30)
    assert response.versions == {"clean": "True"}


async def test_restrictions_block_processes_and_network(tmp_path):
    program = (
        "import os, socket, subprocess\n"
        "from app.scanners.isolation import SandboxOptions\n"
        "from app.scanners.sandbox_child import restrict\n"
        "restrict(SandboxOptions(), 0)\n"
        "blocked = 0\n"
        "for action in (lambda: subprocess.run(['/bin/ls']), lambda: os.system('true'),\n"
        "               lambda: os.fork(), lambda: socket.create_connection(('127.0.0.1', 9))):\n"
        "    try:\n"
        "        action()\n"
        "    except PermissionError:\n"
        "        blocked += 1\n"
        "print(blocked)\n"
    )
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-c", program, stdout=asyncio.subprocess.PIPE
    )
    output, _ = await process.communicate()
    assert output.strip() == b"4"


async def test_engine_exception_is_contained(scanning, tmp_path, monkeypatch):
    async def explode(_request):
        raise RuntimeError("bug")

    monkeypatch.setattr(scanning.document, "scan", explode)
    path = tmp_path / "a.pdf"
    path.write_bytes(samples.pdf())
    outcome = await scanning.scan(path, "a.pdf")
    document = next(r for r in outcome.results if r.engine == "document")
    assert document.status is EngineStatus.ERROR
    assert outcome.decision.verdict is Verdict.PARTIAL


def test_sandbox_options_reject_archive_task_without_work_dir():
    from app.scanners.archive import ArchiveWalker

    with pytest.raises(ValueError, match="work_dir"):
        ArchiveWalker(SandboxOptions(), 0)


async def test_all_engines_report_their_library(scanning):
    """Catches libraries that cannot be loaded, such as a missing libmagic."""
    health = {item.engine: item for item in await scanning.health()}
    assert all(item.available for item in health.values()), health
    assert health["file_type"].version.startswith("libmagic ")
    assert health["archive"].version.startswith("libarchive ")


async def test_libmagic_works_inside_the_sandbox(scanning, tmp_path):
    path = tmp_path / "a.png"
    path.write_bytes(samples.png())
    identity, _ = await scanning.identify(path, "a.png")
    assert identity.description.startswith("PNG image data")
