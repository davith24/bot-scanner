"""Engine A: ClamAV through the clamd daemon."""

import asyncio
import re
import time
from datetime import UTC, datetime

from app.core.config import Settings
from app.core.exceptions import EngineProtocolError, EngineTimeoutError, EngineUnavailableError
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    EngineStatus,
    FindingKind,
    LimitCode,
    Scanner,
    ScanObject,
    ScanRequest,
)
from app.scanners.clamd_client import ClamdClient

ENGINE_NAME = "clamav"
_CONCURRENCY = 4
_VERSION = re.compile(r"ClamAV ([^/]+)(?:/(\d+)/(.+))?")


def parse_version(text: str) -> tuple[str, str, datetime | None]:
    """Split ``ClamAV 1.5.5/28219/Mon Dec 22 08:26:00 2026`` into its parts."""
    match = _VERSION.fullmatch(text.strip())
    if match is None:
        raise EngineProtocolError(f"unexpected clamd version string: {text[:80]}")
    engine, signatures, date_text = match.groups()
    date = None
    if date_text:
        try:
            date = datetime.strptime(date_text.strip(), "%a %b %d %H:%M:%S %Y").replace(tzinfo=UTC)
        except ValueError:
            date = None
    return engine, signatures or "", date


class ClamAVScanner(Scanner):
    name = ENGINE_NAME

    def __init__(self, settings: Settings) -> None:
        self.client = ClamdClient(
            settings.clamav_host, settings.clamav_port, settings.clamav_connect_timeout_seconds
        )

    async def health(self) -> EngineHealth:
        try:
            version, signatures, date = parse_version(await self.client.version())
        except (EngineUnavailableError, EngineTimeoutError, EngineProtocolError) as exc:
            return EngineHealth(engine=self.name, available=False, detail=str(exc))
        return EngineHealth(
            engine=self.name,
            available=bool(signatures),
            version=version,
            signature_version=signatures,
            signature_date=date,
            detail="" if signatures else "no signature database is loaded",
        )

    def applicable(self, request: ScanRequest) -> bool:
        return request.root.identity.size > 0

    async def scan(self, request: ScanRequest) -> EngineResult:
        started = time.monotonic()
        result = EngineResult(engine=self.name)
        health = await self.health()
        if not health.available:
            result.status = EngineStatus.UNAVAILABLE
            result.errors.append(health.detail)
            return result
        result.version = health.version
        result.metadata["signature_version"] = health.signature_version
        if health.signature_date:
            result.metadata["signature_date"] = health.signature_date.isoformat()

        # The submitted file first: its result matters most if time runs out.
        # Extracted items are scanned as well, which covers container formats
        # that ClamAV cannot open and pinpoints the affected item.
        await self._scan_object(result, request.root, request)
        if not result.status.is_failure:
            gate = asyncio.Semaphore(_CONCURRENCY)

            async def guarded(obj: ScanObject) -> None:
                async with gate:
                    if not result.status.is_failure:
                        await self._scan_object(result, obj, request)

            await asyncio.gather(*(guarded(o) for o in request.objects if o.depth > 0))
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    async def _scan_object(
        self, result: EngineResult, obj: ScanObject, request: ScanRequest
    ) -> None:
        try:
            remaining = request.remaining()
            if remaining <= 0:
                raise EngineTimeoutError("no time left for this engine")
            reply = await self.client.scan_file(obj.path, remaining)
        except EngineTimeoutError as exc:
            result.status = EngineStatus.TIMEOUT
            result.errors.append(str(exc))
        except (EngineUnavailableError, EngineProtocolError, OSError) as exc:
            result.status = EngineStatus.ERROR
            result.errors.append(str(exc))
        else:
            interpret_reply(result, obj, reply)


def interpret_reply(result: EngineResult, obj: ScanObject, reply: str) -> None:
    text = reply.removeprefix("stream: ")
    label = obj.display or "file"
    if text == "OK":
        return
    if text.endswith(" FOUND"):
        name = text.removesuffix(" FOUND")
        if name.startswith("Heuristics.Encrypted."):
            result.limit(LimitCode.ENCRYPTED, f"{label} contains password-protected content")
        elif name.startswith("Heuristics.Limits.Exceeded"):
            result.limit(LimitCode.ENGINE_LIMIT, f"{label}: ClamAV scan limit reached")
        elif name.startswith(("Heuristics.", "PUA.")):
            result.add(
                name,
                FindingKind.HEURISTIC,
                "ClamAV heuristic or potentially unwanted application signature",
                category="heuristic",
                object_path=obj.display,
            )
        else:
            result.add(
                name,
                FindingKind.CONFIRMED,
                "Matched a ClamAV malware signature",
                category=name.split(".")[1] if name.count(".") >= 2 else "malware",
                object_path=obj.display,
            )
        return
    if "size limit exceeded" in text:
        result.limit(LimitCode.SIZE, f"{label} exceeds the ClamAV stream limit")
        return
    # An error on one item must not be mistaken for a clean result.
    result.errors.append(f"{label}: {text}"[:200])
    if obj.depth == 0:
        result.status = EngineStatus.ERROR
    else:
        result.limit(LimitCode.ENGINE_LIMIT, f"{label}: not scanned")
