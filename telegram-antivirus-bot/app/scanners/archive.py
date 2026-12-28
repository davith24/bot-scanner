"""Engine F: bounded, in-memory-safe archive extraction with libarchive.

Entry names are only ever recorded as text. Extracted content goes to randomly
named files in a private directory, so traversal names, links and device nodes
in an archive cannot influence where anything is written.
"""

import contextlib
import os
import secrets
import time
from typing import Any

from app.core.security import sanitize_filename
from app.scanners.base import (
    EngineResult,
    EngineStatus,
    FindingKind,
    LimitCode,
    ScanObject,
    ScanRequest,
)
from app.scanners.coverage import Analyzer, has_analyzer
from app.scanners.file_type import identify
from app.scanners.isolation import SandboxedScanner, SandboxOptions, SandboxResponse

ENGINE_NAME = "archive"
# Small, highly repetitive files legitimately exceed any ratio.
_RATIO_FLOOR_BYTES = 10 * 1024 * 1024
_STREAM_FORMATS = frozenset({"gzip", "bzip2", "xz", "zstd"})
_ENCRYPTION_HINTS = ("encrypt", "passphrase", "password")


class _StopWalk(Exception):
    """A global limit was reached; keep what has been extracted so far."""


def _is_encryption_error(exc: Exception) -> bool:
    text = str(exc).lower()
    return any(hint in text for hint in _ENCRYPTION_HINTS)


def is_unsafe_name(name: str) -> bool:
    """True for names that escape the extraction directory when joined naively."""
    normalized = name.replace("\\", "/")
    return ".." in normalized.split("/")


def is_absolute_name(name: str) -> bool:
    normalized = name.replace("\\", "/")
    return normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":")


def _native_flag(function: str, pointer: Any) -> bool:
    """Call an ``int f(void *)`` libarchive function that libarchive-c does not wrap."""
    import ctypes

    from libarchive import ffi

    native = getattr(ffi.libarchive, function)
    native.argtypes = [ctypes.c_void_p]
    native.restype = ctypes.c_int
    return bool(native(pointer) > 0)


def _as_text(value: str | bytes | None) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value or ""


class ArchiveWalker:
    def __init__(self, options: SandboxOptions, deadline: float) -> None:
        if options.work_dir is None:
            raise ValueError("work_dir is required")
        self._options = options
        self._work_dir = options.work_dir
        self._deadline = deadline
        self._entries = 0
        self._total_bytes = 0
        self._encrypted = 0
        self._root_size = 1
        self.objects: list[ScanObject] = []
        self.result = EngineResult(engine=ENGINE_NAME)

    def walk(self, root: ScanObject) -> None:
        self._root_size = max(1, root.identity.size)
        with contextlib.suppress(_StopWalk):
            self._open(root, level=1)
        if self._encrypted:
            self.result.limit(
                LimitCode.ENCRYPTED, f"{self._encrypted} password-protected item(s) not inspected"
            )
            self.result.encrypted = not self.objects
        self.result.metadata.update(
            {
                "entries": str(self._entries),
                "extracted": str(len(self.objects)),
                "decompressed_bytes": str(self._total_bytes),
            }
        )

    def _open(self, container: ScanObject, level: int) -> None:
        import libarchive

        encrypted_before = self._encrypted
        extracted_before = len(self.objects)
        format_name = "all"
        if container.identity.format_id in _STREAM_FORMATS:
            format_name = self._stream_format(container)
        try:
            with libarchive.file_reader(str(container.path), format_name=format_name) as archive:
                for entry in archive:
                    self._check_budget()
                    self._entry(entry, container, level, raw=format_name == "raw")
                if (
                    _native_flag("archive_read_has_encrypted_entries", archive._pointer)
                    and self._encrypted == encrypted_before
                ):
                    self._encrypted += 1
        except libarchive.ArchiveError as exc:
            if _is_encryption_error(exc):
                if self._encrypted == encrypted_before:
                    self._encrypted += 1
            else:
                self.result.limit(
                    LimitCode.CORRUPT,
                    f"{container.display or 'archive'}: damaged or unsupported structure "
                    f"after {len(self.objects) - extracted_before} item(s)",
                )

    @staticmethod
    def _stream_format(container: ScanObject) -> str:
        """Distinguish compressed tarballs from single compressed files."""
        import libarchive

        try:
            with libarchive.file_reader(str(container.path), format_name="all") as archive:
                for _ in archive:
                    return "all"
        except libarchive.ArchiveError:
            pass
        return "raw"

    def _check_budget(self) -> None:
        if time.monotonic() > self._deadline:
            self.result.limit(LimitCode.TIME, "archive extraction time limit reached")
            raise _StopWalk
        self._entries += 1
        if self._entries > self._options.max_entries:
            self._entries -= 1
            self.result.limit(
                LimitCode.ENTRIES, f"more than {self._options.max_entries} archive entries"
            )
            raise _StopWalk

    def _entry(self, entry: Any, container: ScanObject, level: int, *, raw: bool) -> None:
        original = _as_text(entry.pathname)
        if raw and container.display:
            original = container.display.rsplit("/", 1)[-1].rpartition(".")[0]
        elif raw:
            original = "content"
        parts = [sanitize_filename(p, "_") for p in original.replace("\\", "/").split("/") if p]
        shown = "/".join(parts) or "unnamed"
        display = f"{container.display} → {shown}" if container.display else shown

        if is_unsafe_name(original):
            self.result.add(
                "Archive.PathTraversal",
                FindingKind.HEURISTIC,
                "An entry name tries to escape the extraction directory",
                category="archive-structure",
                object_path=display,
            )
        elif is_absolute_name(original):
            self.result.add(
                "Archive.AbsolutePath",
                FindingKind.WARNING,
                "An entry uses an absolute path",
                category="archive-structure",
                object_path=display,
            )
        if entry.issym or entry.islnk:
            target = _as_text(entry.linkpath)
            if is_unsafe_name(target) or is_absolute_name(target):
                self.result.add(
                    "Archive.ExternalLink",
                    FindingKind.WARNING,
                    "A link points outside the archive; it was not followed",
                    category="archive-structure",
                    object_path=display,
                )
            return
        if not entry.isfile and not raw:
            return  # directories, devices, sockets
        if _native_flag("archive_entry_is_encrypted", entry._entry_p):
            self._encrypted += 1
            return
        self._extract(entry, container, display, original, level)

    def _extract(
        self, entry: Any, container: ScanObject, display: str, original: str, level: int
    ) -> None:
        import libarchive

        target = self._work_dir / secrets.token_hex(16)
        written = 0
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            with os.fdopen(os.open(target, flags, 0o600), "wb") as output:
                for block in entry.get_blocks():
                    self._total_bytes += len(block)
                    self._enforce_expansion(display)
                    output.write(block)
                    written += len(block)
        except _StopWalk:
            target.unlink(missing_ok=True)
            raise
        except libarchive.ArchiveError as exc:
            target.unlink(missing_ok=True)
            if _is_encryption_error(exc):
                self._encrypted += 1
                return
            self.result.limit(LimitCode.CORRUPT, f"{display}: could not be decompressed")
            if getattr(exc, "retcode", None) == -30:  # ARCHIVE_FATAL: reader is unusable
                raise
            return
        if written == 0:
            target.unlink(missing_ok=True)
            return
        child = ScanObject(
            path=target,
            display=display[:400],
            identity=identify(target, original),
            depth=level,
            container=container.identity.format_id,
        )
        self.objects.append(child)
        if has_analyzer(child.identity.format_id, Analyzer.ARCHIVE):
            if level >= self._options.max_depth:
                self.result.limit(
                    LimitCode.DEPTH, f"nesting deeper than {self._options.max_depth} levels"
                )
            else:
                self._open(child, level + 1)

    def _enforce_expansion(self, display: str) -> None:
        if self._total_bytes > self._options.max_total_bytes:
            self.result.limit(
                LimitCode.SIZE,
                f"more than {self._options.max_total_bytes // (1024 * 1024)} MB decompressed",
            )
            raise _StopWalk
        if (
            self._total_bytes > _RATIO_FLOOR_BYTES
            and self._total_bytes / self._root_size > self._options.max_ratio
        ):
            self.result.add(
                "Archive.ExcessiveCompression",
                FindingKind.WARNING,
                f"Expands more than {self._options.max_ratio} times; possible archive bomb",
                category="archive-structure",
                object_path=display,
            )
            self.result.limit(LimitCode.RATIO, f"compression ratio above {self._options.max_ratio}")
            raise _StopWalk
        if time.monotonic() > self._deadline:
            self.result.limit(LimitCode.TIME, "archive extraction time limit reached")
            raise _StopWalk


class ArchiveScanner(SandboxedScanner):
    name = ENGINE_NAME
    task = "archive"

    def select(self, request: ScanRequest) -> list[ScanObject]:
        root = request.root
        return [root] if has_analyzer(root.identity.format_id, Analyzer.ARCHIVE) else []

    async def extract(self, request: ScanRequest, work_dir: os.PathLike[str]) -> SandboxResponse:
        """Unpack the root object. Extracted objects are returned for other engines."""
        response = await self.execute(request, [request.root], work_dir=work_dir)
        if response.result is not None and response.result.status is EngineStatus.TIMEOUT:
            response.result.limit(LimitCode.TIME, "archive extraction time limit reached")
        return response
