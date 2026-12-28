"""Runs parsers in short-lived, resource-limited child processes.

Third-party parsers handle hostile input, so none of them runs inside the
worker process. A child gets an empty environment (no credentials), hard
resource limits and a wall-clock deadline after which its process group is
killed. See ``sandbox_child.py`` for the restrictions applied inside.
"""

import asyncio
import contextlib
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from app.core.config import PROJECT_ROOT, Settings
from app.core.exceptions import EngineTimeoutError, SandboxError
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    EngineStatus,
    FileIdentity,
    Scanner,
    ScanObject,
    ScanRequest,
)

MAX_OUTPUT_BYTES = 8 * 1024 * 1024

Task = Literal["identify", "archive", "yara", "document", "executable", "versions"]


class SandboxOptions(BaseModel):
    max_depth: int = 3
    max_entries: int = 1000
    max_total_bytes: int = 200 * 1024 * 1024
    max_ratio: int = 200
    time_budget: float = 60.0
    memory_bytes: int = 1024 * 1024 * 1024
    work_dir: Path | None = None
    compiled_rules: Path | None = None
    rule_index: Path | None = None
    rule_timeout: int = 60


class SandboxRequest(BaseModel):
    task: Task
    name: str = ""
    objects: list[ScanObject] = Field(default_factory=list)
    path: Path | None = None
    options: SandboxOptions = Field(default_factory=SandboxOptions)


class SandboxResponse(BaseModel):
    result: EngineResult | None = None
    identity: FileIdentity | None = None
    objects: list[ScanObject] = Field(default_factory=list)
    versions: dict[str, str] = Field(default_factory=dict)


def _child_environment() -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    # LIBARCHIVE names the shared library (set in the Dockerfile, avoids a search);
    # the others are only present when measuring test coverage inside children.
    for key in ("LIBARCHIVE", "COVERAGE_PROCESS_START", "COVERAGE_PROCESS_CONFIG"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


async def _read_limited(stream: asyncio.StreamReader, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while chunk := await stream.read(65536):
        total += len(chunk)
        if total > limit:
            raise SandboxError("analysis output exceeded its size limit")
        chunks.append(chunk)
    return b"".join(chunks)


async def _drain(stream: asyncio.StreamReader) -> None:
    while await stream.read(65536):
        pass


async def run_sandboxed(request: SandboxRequest, timeout: float) -> SandboxResponse:
    """Execute one task in a child process and return its validated response."""
    if timeout <= 0:
        raise EngineTimeoutError("no time left for this engine")
    request.options.time_budget = max(0.5, timeout - 1.0)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "app.scanners.sandbox_child",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_child_environment(),
        cwd=PROJECT_ROOT,
        start_new_session=True,
    )
    assert process.stdin and process.stdout and process.stderr  # noqa: S101
    readers = [
        asyncio.create_task(_read_limited(stream, MAX_OUTPUT_BYTES))
        for stream in (process.stdout, process.stderr)
    ]
    try:
        async with asyncio.timeout(timeout):
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                process.stdin.write(request.model_dump_json().encode())
                await process.stdin.drain()
            process.stdin.close()
            stdout, stderr = await asyncio.gather(*readers)
            code = await process.wait()
    except TimeoutError as exc:
        raise EngineTimeoutError(f"{request.task} exceeded {timeout:.0f}s") from exc
    finally:
        # Also reaps grandchildren, should a library ever manage to start one.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        for reader in readers:
            reader.cancel()
        await asyncio.gather(*readers, return_exceptions=True)
        # wait() only returns once both pipes reached EOF, and a reader whose
        # buffer is full has stopped reading. Without draining, a child that
        # floods its output would block the worker forever.
        await asyncio.gather(_drain(process.stdout), _drain(process.stderr))
        await process.wait()
    if code != 0:
        reason = f"signal {-code}" if code < 0 else f"exit code {code}"
        last_line = stderr.decode("utf-8", "replace").strip().rsplit("\n", 1)[-1][:200]
        raise SandboxError(f"analysis process ended with {reason}: {last_line}")
    try:
        return SandboxResponse.model_validate_json(stdout)
    except ValidationError as exc:
        raise SandboxError("analysis process returned invalid output") from exc


async def library_versions() -> dict[str, str]:
    """Versions of the analysis libraries, keyed by task."""
    response = await run_sandboxed(SandboxRequest(task="versions"), timeout=30)
    return response.versions


class SandboxedScanner(Scanner):
    """Base adapter for engines implemented as sandbox tasks."""

    name: str
    task: Task

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.version = ""

    def options(self) -> SandboxOptions:
        return SandboxOptions(
            max_depth=self._settings.max_archive_depth,
            max_entries=self._settings.max_archive_entries,
            max_total_bytes=self._settings.max_decompressed_bytes,
            max_ratio=self._settings.max_compression_ratio,
            memory_bytes=self._settings.analyzer_memory_mb * 1024 * 1024,
        )

    def select(self, request: ScanRequest) -> list[ScanObject]:
        """Objects this engine can analyse."""
        return request.objects

    def applicable(self, request: ScanRequest) -> bool:
        return bool(self.select(request))

    async def health(self) -> EngineHealth:
        try:
            self.version = (await library_versions()).get(self.task, "")
        except (EngineTimeoutError, SandboxError, OSError) as exc:
            return EngineHealth(engine=self.name, available=False, detail=str(exc))
        available = bool(self.version)
        return EngineHealth(
            engine=self.name,
            available=available,
            version=self.version,
            detail="" if available else "required library is missing",
        )

    async def execute(
        self, request: ScanRequest, objects: list[ScanObject], **extra: Any
    ) -> SandboxResponse:
        """Run the task and convert infrastructure failures into a result."""
        started = time.monotonic()
        options = self.options().model_copy(update=extra)
        try:
            response = await run_sandboxed(
                SandboxRequest(
                    task=self.task, name=request.filename, objects=objects, options=options
                ),
                timeout=request.remaining(),
            )
            if response.result is None:
                raise SandboxError("analysis process returned no result")
        except EngineTimeoutError as exc:
            response = SandboxResponse(
                result=EngineResult(
                    engine=self.name, status=EngineStatus.TIMEOUT, errors=[str(exc)]
                )
            )
        except (SandboxError, OSError) as exc:
            response = SandboxResponse(
                result=EngineResult(engine=self.name, status=EngineStatus.ERROR, errors=[str(exc)])
            )
        result = response.result
        assert result is not None  # noqa: S101
        result.engine = self.name
        result.version = result.version or self.version
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return response

    async def scan(self, request: ScanRequest) -> EngineResult:
        response = await self.execute(request, self.select(request))
        assert response.result is not None  # noqa: S101
        return response.result
