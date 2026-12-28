"""Contracts shared by every scanning engine."""

import time
from abc import ABC, abstractmethod
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field


class EngineStatus(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED = "skipped"  # not applicable to this file
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    ERROR = "error"

    @property
    def is_failure(self) -> bool:
        return self in (EngineStatus.UNAVAILABLE, EngineStatus.TIMEOUT, EngineStatus.ERROR)


class FindingKind(StrEnum):
    CONFIRMED = "confirmed"  # matched a malware signature
    HEURISTIC = "heuristic"  # behaviour or structure commonly abused by malware
    WARNING = "warning"  # noteworthy metadata; never changes the verdict


class LimitCode(StrEnum):
    """Reasons why coverage is incomplete. Each code has a translation."""

    ENCRYPTED = "encrypted"
    DEPTH = "depth"
    ENTRIES = "entries"
    SIZE = "size"
    RATIO = "ratio"
    TIME = "time"
    CORRUPT = "corrupt"
    UNSUPPORTED = "unsupported"
    NO_DEEP_ANALYSIS = "no_deep_analysis"
    ENGINE_LIMIT = "engine_limit"
    UNIDENTIFIED = "unidentified"


class Limitation(BaseModel):
    code: LimitCode
    detail: str = ""


class Finding(BaseModel):
    name: str
    kind: FindingKind
    evidence: str = ""
    category: str = ""
    # Path inside the scanned container; empty for the submitted file itself.
    # Never contains the submitted filename, because results may be reused.
    object_path: str = ""


class EngineResult(BaseModel):
    engine: str
    version: str = ""
    status: EngineStatus = EngineStatus.COMPLETED
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[Limitation] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)
    duration_ms: int = 0
    # True when encryption prevented the engine from seeing any content.
    encrypted: bool = False

    def limit(self, code: LimitCode, detail: str = "") -> None:
        """Record incomplete coverage once per distinct reason."""
        item = Limitation(code=code, detail=detail[:200])
        if item not in self.limitations and len(self.limitations) < 25:
            self.limitations.append(item)
        if self.status is EngineStatus.COMPLETED:
            self.status = EngineStatus.PARTIAL

    def add(
        self,
        name: str,
        kind: FindingKind,
        evidence: str = "",
        *,
        category: str = "",
        object_path: str = "",
    ) -> None:
        finding = Finding(
            name=name[:200],
            kind=kind,
            evidence=evidence[:500],
            category=category[:60],
            object_path=object_path[:400],
        )
        if finding in self.findings:
            return
        if len(self.findings) >= 200:
            # Never let harmless warnings crowd out a real detection.
            if kind is FindingKind.WARNING:
                return
            for index, existing in enumerate(self.findings):
                if existing.kind is FindingKind.WARNING:
                    del self.findings[index]
                    break
        self.findings.append(finding)


class FileIdentity(BaseModel):
    format_id: str
    label: str
    mime: str
    description: str = ""
    extension: str = ""
    size: int = 0
    extension_mismatch: bool = False


class ScanObject(BaseModel):
    """One piece of content to analyse: the upload or something extracted from it."""

    path: Path
    display: str = ""
    identity: FileIdentity
    depth: int = 0
    container: str = ""  # format_id of the enclosing container


class ScanRequest(BaseModel):
    """Everything an engine needs."""

    filename: str = ""  # display name; engines must not copy it into findings
    root: ScanObject
    objects: list[ScanObject]
    deadline: float  # time.monotonic() value

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())


class EngineHealth(BaseModel):
    engine: str
    available: bool
    version: str = ""
    detail: str = ""
    signature_version: str = ""
    signature_date: datetime | None = None


class Scanner(ABC):
    """Shared interface implemented by every engine adapter."""

    name: str

    @abstractmethod
    async def health(self) -> EngineHealth: ...

    @abstractmethod
    def applicable(self, request: ScanRequest) -> bool: ...

    @abstractmethod
    async def scan(self, request: ScanRequest) -> EngineResult: ...
