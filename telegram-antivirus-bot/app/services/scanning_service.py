"""Coordinates the engines for one file."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel

from app.core.config import Settings
from app.core.exceptions import EngineTimeoutError, SandboxError
from app.core.logging import get_logger
from app.scanners.archive import ArchiveScanner
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    EngineStatus,
    FileIdentity,
    LimitCode,
    Scanner,
    ScanObject,
    ScanRequest,
)
from app.scanners.clamav import ClamAVScanner
from app.scanners.coverage import BY_ID
from app.scanners.document import DocumentScanner
from app.scanners.executable import ExecutableScanner
from app.scanners.file_type import FileTypeScanner, extension_of
from app.scanners.isolation import SandboxOptions, SandboxRequest, run_sandboxed
from app.scanners.yara import YaraScanner
from app.services.file_service import Quarantine
from app.services.verdict_service import Decision, decide

log = get_logger(__name__)


class Stage(StrEnum):
    """Real processing steps, in order. Shown to the user as they happen."""

    QUEUED = "queued"
    IDENTIFYING = "identifying"
    EXTRACTING = "extracting"
    SCANNING = "scanning"  # signature engines and static analysis run in parallel
    REPORTING = "reporting"
    DONE = "done"


StageCallback = Callable[[Stage], Awaitable[None]]


class ScanOutcome(BaseModel):
    identity: FileIdentity
    results: list[EngineResult]
    decision: Decision
    duration_ms: int


class ScanningService:
    def __init__(self, settings: Settings, quarantine: Quarantine) -> None:
        self._settings = settings
        self._quarantine = quarantine
        self.file_type = FileTypeScanner()
        self.clamav: Scanner = ClamAVScanner(settings)
        self.yara: Scanner = YaraScanner(settings)
        self.archive = ArchiveScanner(settings)
        self.document: Scanner = DocumentScanner(settings)
        self.executable: Scanner = ExecutableScanner(settings)
        self._library_health: list[EngineHealth] | None = None

    @property
    def scanners(self) -> list[Scanner]:
        return [
            self.clamav,
            self.yara,
            self.file_type,
            self.document,
            self.executable,
            self.archive,
        ]

    async def health(self) -> list[EngineHealth]:
        return list(await asyncio.gather(*(scanner.health() for scanner in self.scanners)))

    async def live_health(self) -> list[EngineHealth]:
        """Like ``health`` but cheap enough to run before every scan.

        Library versions cannot change while the process runs, so only the
        engines with replaceable signatures are queried again.
        """
        if self._library_health is None:
            everything = await self.health()
            if all(item.available for item in everything):
                self._library_health = everything
            return everything
        changing = await asyncio.gather(self.clamav.health(), self.yara.health())
        names = {item.engine for item in changing}
        return [*changing, *(h for h in self._library_health if h.engine not in names)]

    async def identify(self, path: Path, filename: str) -> tuple[FileIdentity, EngineResult]:
        """Identify the file. A failure degrades to "unknown" and is reported."""
        started = time.monotonic()
        try:
            response = await run_sandboxed(
                SandboxRequest(
                    task="identify",
                    name=filename,
                    path=path,
                    options=SandboxOptions(
                        memory_bytes=self._settings.analyzer_memory_mb * 1024 * 1024
                    ),
                ),
                timeout=min(30, self._settings.scan_timeout_seconds),
            )
            if response.identity is None:
                raise SandboxError("identification returned no result")
        except (SandboxError, EngineTimeoutError, OSError) as exc:
            fmt = BY_ID["unknown"]
            identity = FileIdentity(
                format_id=fmt.id,
                label=fmt.label,
                mime=fmt.mime,
                extension=extension_of(filename),
                size=await asyncio.to_thread(lambda: path.stat().st_size),
            )
            failure = EngineResult(
                engine=self.file_type.name,
                status=EngineStatus.TIMEOUT
                if isinstance(exc, EngineTimeoutError)
                else EngineStatus.ERROR,
                errors=[str(exc)],
            )
            return identity, failure
        identity = response.identity
        root = ScanObject(path=path, identity=identity)
        result = await self.file_type.scan(
            ScanRequest(filename=filename, root=root, objects=[root], deadline=0)
        )
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return identity, result

    async def scan(
        self,
        path: Path,
        filename: str,
        external: list[EngineResult] | None = None,
        on_stage: StageCallback | None = None,
    ) -> ScanOutcome:
        async def announce(stage: Stage) -> None:
            if on_stage is not None:
                await on_stage(stage)

        started = time.monotonic()
        deadline = started + self._settings.scan_timeout_seconds
        await announce(Stage.IDENTIFYING)
        identity, type_result = await self.identify(path, filename)
        root = ScanObject(path=path, identity=identity)
        request = ScanRequest(filename=filename, root=root, objects=[root], deadline=deadline)

        with self._quarantine.work_dir() as work_dir:
            archive_result = EngineResult(engine=self.archive.name, status=EngineStatus.SKIPPED)
            if self.archive.applicable(request):
                await announce(Stage.EXTRACTING)
                # Reserve time so that a slow archive cannot starve the signature engines.
                budget = request.model_copy(
                    update={"deadline": started + self._settings.scan_timeout_seconds * 0.4}
                )
                response = await self.archive.extract(budget, work_dir)
                if response.result is not None:
                    archive_result = response.result
                request.objects += response.objects
                _note_member_gaps(archive_result, response.objects)

            await announce(Stage.SCANNING)
            engines = [self.clamav, self.yara, self.document, self.executable]
            scanned = await asyncio.gather(*(self._run(engine, request) for engine in engines))

        results = [*scanned[:2], type_result, *scanned[2:], archive_result, *(external or [])]
        return ScanOutcome(
            identity=identity,
            results=results,
            decision=decide(identity, results, self._settings.required_engines),
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    @staticmethod
    async def _run(engine: Scanner, request: ScanRequest) -> EngineResult:
        """One engine must never take the others down with it."""
        if not engine.applicable(request):
            return EngineResult(engine=engine.name, status=EngineStatus.SKIPPED)
        try:
            return await engine.scan(request)
        except Exception as exc:
            log.exception("engine_crashed", engine=engine.name)
            return EngineResult(
                engine=engine.name, status=EngineStatus.ERROR, errors=[type(exc).__name__]
            )


def _note_member_gaps(result: EngineResult, members: list[ScanObject]) -> None:
    """An archive is only fully covered when its members are."""
    for member in members:
        fmt = BY_ID[member.identity.format_id]
        if fmt.gap and fmt.id not in ("unknown", "empty"):
            result.limit(LimitCode.NO_DEEP_ANALYSIS, f"{member.display}: {fmt.gap}")
