"""Engine C: file identification, independent of the filename."""

import contextlib
import re
import zipfile
from pathlib import Path

from app.core.exceptions import AppError
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    FileIdentity,
    FindingKind,
    LimitCode,
    Scanner,
    ScanRequest,
)
from app.scanners.coverage import (
    BY_ID,
    EXECUTABLE_EXTENSIONS,
    OOXML_FORMATS,
    TEXT_FORMATS,
    formats_for_extension,
)

ENGINE_NAME = "file_type"
_HEAD_SIZE = 8192

_MAGIC: tuple[tuple[int, bytes, str], ...] = (
    (0, b"\x7fELF", "elf"),
    (0, b"\xfe\xed\xfa\xce", "macho"),
    (0, b"\xfe\xed\xfa\xcf", "macho"),
    (0, b"\xce\xfa\xed\xfe", "macho"),
    (0, b"\xcf\xfa\xed\xfe", "macho"),
    (0, b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
    (0, b"MSCF\x00\x00\x00\x00", "cab"),
    (0, b"xar!", "xar"),
    (0, b"!<arch>\ndebian", "deb"),
    (0, b"\xed\xab\xee\xdb", "rpm"),
    (257, b"ustar", "tar"),
    (0, b"070701", "cpio"),
    (0, b"070702", "cpio"),
    (0, b"070707", "cpio"),
    (0, b"{\\rt", "rtf"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"II*\x00", "tiff"),
    (0, b"MM\x00*", "tiff"),
    (0, b"ID3", "mp3"),
    (0, b"OggS", "ogg"),
    (0, b"\x1a\x45\xdf\xa3", "mkv"),
)
_RIFF = {b"WEBP": "webp", b"WAVE": "wav", b"AVI ": "avi"}
_LIBMAGIC_MIME = {
    "image/bmp": "bmp",
    "image/x-ms-bmp": "bmp",
    "audio/mpeg": "mp3",
    "application/x-tar": "tar",
    "application/x-iso9660-image": "iso",
    "application/pdf": "pdf",
}
_TEXT_MIME = {
    "text/x-python": "python",
    "text/x-script.python": "python",
    "text/x-shellscript": "shell",
    "text/x-php": "php",
    "text/x-msdos-batch": "batch",
    "text/html": "html",
    "image/svg+xml": "svg",
    "text/xml": "xml",
    "application/json": "json",
    "text/x-c": "c",
    "text/x-c++": "c",
    "text/x-java": "java",
    "text/csv": "csv",
}


def extension_of(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    stem, dot, ext = base.rpartition(".")
    return ext.lower().strip() if dot and stem else ""


def _identify_zip(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if "mimetype" in names and archive.getinfo("mimetype").file_size < 200:
                info = archive.getinfo("mimetype")
                if not info.flag_bits & 1:
                    mime = archive.read(info).decode("ascii", "replace").strip()
                    for fmt in ("odt", "ods", "odp"):
                        if mime.startswith(BY_ID[fmt].mime):
                            return fmt
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, RuntimeError, KeyError):
        return "zip"
    if "[Content_Types].xml" in names:
        for prefix, fmt in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx")):
            if any(name.startswith(prefix) for name in names):
                return fmt
    if "AndroidManifest.xml" in names:
        return "apk"
    if "BundleConfig.pb" in names:
        return "aab"
    if any(re.match(r"Payload/[^/]+\.app/", name) for name in names):
        return "ipa"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    return "zip"


def _identify_ole(path: Path) -> str:
    import olefile

    try:
        with olefile.OleFileIO(str(path)) as ole:
            if ole.exists("EncryptedPackage"):
                return "ooxml_encrypted"
            if ole.exists("WordDocument"):
                return "ole_doc"
            if ole.exists("Workbook") or ole.exists("Book"):
                return "ole_xls"
            if ole.exists("PowerPoint Document"):
                return "ole_ppt"
            if str(ole.root.clsid).upper().startswith("000C10"):
                return "msi"
    except Exception:  # olefile raises many types on malformed input
        return "ole"
    return "ole"


def _identify_binary(path: Path, head: bytes, size: int) -> str | None:
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _identify_zip(path)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _identify_ole(path)
    if head.startswith(b"MZ"):
        with path.open("rb") as handle:
            handle.seek(0x3C)
            offset = int.from_bytes(handle.read(4), "little")
            handle.seek(min(offset, size))
            return "pe" if handle.read(4) == b"PE\x00\x00" else "dos_mz"
    if head.startswith(b"\xca\xfe\xba\xbe") and len(head) >= 8:
        # Shared by Java classes (major version >= 45) and fat Mach-O (few architectures).
        return "java_class" if int.from_bytes(head[4:8], "big") >= 45 else "macho"
    if head.startswith(b"RIFF") and head[8:12] in _RIFF:
        return _RIFF[head[8:12]]
    if head[4:8] == b"ftyp":
        return "mov" if head[8:12] == b"qt  " else "mp4"
    for offset, magic, format_id in _MAGIC:
        if head[offset : offset + len(magic)] == magic:
            return format_id
    if b"%PDF-" in head[:1024]:
        return "pdf"
    with path.open("rb") as handle:
        if size > 512:
            handle.seek(size - 512)
            if handle.read(4) == b"koly":
                return "dmg"
        if size > 32774:
            handle.seek(32769)
            if handle.read(5) == b"CD001":
                return "iso"
    return None


def _looks_like_text(head: bytes) -> bool:
    if not head:
        return False
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in head:
        return False
    control = sum(byte < 32 and byte not in b"\t\n\r\f\x1b" for byte in head)
    return control / len(head) < 0.02


def _identify_text(head: bytes, mime: str, extension: str) -> str:
    sample = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    lowered = sample[:2048].lower()
    if sample.startswith(b"#!"):
        first = sample.split(b"\n", 1)[0]
        for needle, fmt in ((b"python", "python"), (b"php", "php"), (b"node", "javascript")):
            if needle in first:
                return fmt
        return "shell" if b"sh" in first else "source"
    if lowered.startswith(b"<?php"):
        return "php"
    if b"<svg" in lowered and (lowered.startswith((b"<svg", b"<?xml", b"<!--", b"<!doctype svg"))):
        return "svg"
    if lowered.startswith((b"<!doctype html", b"<html")):
        return "html"
    # Plain-text languages are ambiguous by content, so the extension decides
    # between text formats. It can never turn binary content into text.
    candidates = formats_for_extension(extension) & TEXT_FORMATS
    if candidates:
        return min(candidates)
    if lowered.startswith(b"<?xml"):
        return "xml"
    return _TEXT_MIME.get(mime, "text")


def _libmagic(path: Path) -> tuple[str, str]:
    """Return (mime, description); empty strings when libmagic is missing."""
    try:
        import magic

        return magic.from_file(str(path), mime=True), magic.from_file(str(path))
    except Exception:  # the built-in table still identifies the format
        return "", ""


def preload() -> str:
    """Load libmagic and return its version, or an empty string.

    Must run before the sandbox closes: locating a shared library starts a
    helper process on Linux.
    """
    with contextlib.suppress(ImportError):
        import pylibmagic  # noqa: F401  (bundled library for macOS development)
    try:
        import magic

        magic.from_buffer(b"text", mime=True)  # opens the signature database
        number: int = magic.version()  # type: ignore[no-untyped-call]
        return f"libmagic {number / 100:.2f}"
    except Exception:
        return ""


def identify(path: Path, name: str) -> FileIdentity:
    size = path.stat().st_size
    extension = extension_of(name)
    if size == 0:
        fmt = BY_ID["empty"]
        return FileIdentity(
            format_id=fmt.id, label=fmt.label, mime=fmt.mime, extension=extension, size=0
        )
    with path.open("rb") as handle:
        head = handle.read(_HEAD_SIZE)
    mime, description = _libmagic(path)
    format_id = _identify_binary(path, head, size)
    if format_id is None and mime in _LIBMAGIC_MIME:
        format_id = _LIBMAGIC_MIME[mime]
    if format_id is None and _looks_like_text(head):
        format_id = _identify_text(head, mime, extension)
    if format_id is None:
        format_id = "dos_com" if extension == "com" and size <= 65_280 else "unknown"
    fmt = BY_ID[format_id]
    return FileIdentity(
        format_id=format_id,
        label=fmt.label,
        mime=fmt.mime if format_id != "unknown" or not mime else mime,
        description=description[:200],
        extension=extension,
        size=size,
        extension_mismatch=_mismatch(format_id, extension),
    )


def _mismatch(format_id: str, extension: str) -> bool:
    expected = formats_for_extension(extension)
    if not expected or format_id in expected or format_id in ("unknown", "empty", "ole"):
        return False
    if format_id in TEXT_FORMATS and expected & TEXT_FORMATS:
        return False
    # A generic ZIP inside a ZIP-based type, or tar inside .gz names, is not suspicious.
    if format_id == "zip" and expected & (OOXML_FORMATS | {"apk", "aab", "ipa", "jar"}):
        return False
    return not (format_id == "jar" and "apk" in expected)


def describe_identity(result: EngineResult, identity: FileIdentity, name: str) -> None:
    """Turn an identity into report findings. A mismatch is only ever a warning."""
    if identity.extension_mismatch:
        result.add(
            "FileType.ExtensionMismatch",
            FindingKind.WARNING,
            f"Extension .{identity.extension} does not match the actual type: {identity.label}",
            category="file-type",
        )
    parts = name.lower().rsplit(".", 2)
    if (
        len(parts) == 3
        and parts[2].strip() in EXECUTABLE_EXTENSIONS
        and formats_for_extension(parts[1].strip())
        and parts[1].strip() not in EXECUTABLE_EXTENSIONS
    ):
        result.add(
            "FileType.DoubleExtension",
            FindingKind.WARNING,
            f"The name ends in .{parts[1].strip()}.{parts[2].strip()}, "
            "which can disguise a program as a document",
            category="file-type",
        )
    if identity.format_id in ("unknown", "empty"):
        result.limit(LimitCode.UNIDENTIFIED, BY_ID[identity.format_id].gap)
    elif gap := BY_ID[identity.format_id].gap:
        result.limit(LimitCode.NO_DEEP_ANALYSIS, gap)
    result.metadata.update(
        {"type": identity.label, "mime": identity.mime, "description": identity.description}
    )


class FileTypeScanner(Scanner):
    """Reports the identity computed when the scan started."""

    name = ENGINE_NAME

    def __init__(self) -> None:
        self.version = ""

    async def health(self) -> EngineHealth:
        from app.scanners.isolation import library_versions

        try:
            self.version = (await library_versions()).get("identify", "")
        except AppError as exc:
            return EngineHealth(engine=self.name, available=False, detail=str(exc))
        return EngineHealth(
            engine=self.name,
            available=bool(self.version),
            version=self.version,
            detail="" if self.version else "libmagic is missing",
        )

    def applicable(self, request: ScanRequest) -> bool:
        return True

    async def scan(self, request: ScanRequest) -> EngineResult:
        result = EngineResult(engine=self.name, version=self.version)
        describe_identity(result, request.root.identity, request.filename)
        return result
