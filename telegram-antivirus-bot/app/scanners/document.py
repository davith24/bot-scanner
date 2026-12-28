"""Engine D: static document analysis. Macros and embedded content are never run."""

import contextlib
import re
import time
import zipfile
from pathlib import Path
from typing import Any

from app.scanners.base import (
    EngineResult,
    FindingKind,
    LimitCode,
    ScanObject,
    ScanRequest,
)
from app.scanners.coverage import (
    DOCUMENT_CONTAINERS,
    EXECUTABLE_EXTENSIONS,
    ODF_FORMATS,
    OOXML_FORMATS,
    Analyzer,
    has_analyzer,
)
from app.scanners.file_type import extension_of
from app.scanners.isolation import SandboxedScanner

ENGINE_NAME = "document"
_MAX_PART_BYTES = 20 * 1024 * 1024
_MAX_PDF_OBJECTS = 50_000

# Macro keywords (as reported by olevba) that start programs, fetch payloads or
# touch memory. Combined with auto-execution they justify a heuristic finding.
_RISKY_MACRO_KEYWORDS = frozenset(
    k.lower()
    for k in (
        "Shell", "WScript.Shell", "Shell.Application", "ShellExecute", "ShellExecuteA",
        "Run", "PowerShell", "cmd.exe", "mshta", "regsvr32", "rundll32", "certutil",
        "URLDownloadToFileA", "URLDownloadToFile", "Msxml2.XMLHTTP", "Microsoft.XMLHTTP",
        "MSXML2.ServerXMLHTTP", "Net.WebClient", "DownloadFile", "DownloadString",
        "ADODB.Stream", "SaveToFile", "CreateThread", "CreateUserThread", "VirtualAlloc",
        "VirtualAllocEx", "RtlMoveMemory", "WriteProcessMemory", "Win32_Process", "EXEC",
    )
)  # fmt: skip

_PDF_KEYS = {
    "/JS": "JavaScript",
    "/JavaScript": "JavaScript",
    "/Launch": "Launch",
    "/OpenAction": "OpenAction",
    "/AA": "AdditionalActions",
    "/EmbeddedFile": "EmbeddedFile",
    "/RichMedia": "RichMedia",
    "/XFA": "XFA",
    "/GoToR": "RemoteGoTo",
    "/GoToE": "EmbeddedGoTo",
    "/SubmitForm": "SubmitForm",
}


def preload() -> None:
    """Import parsers before the sandbox closes."""
    import defusedxml.ElementTree
    import olefile
    import oletools.oleobj
    import oletools.olevba
    import oletools.rtfobj
    import pypdf  # noqa: F401


def analyze_documents(objects: list[ScanObject], deadline: float) -> EngineResult:
    result = EngineResult(engine=ENGINE_NAME)
    for obj in objects:
        if time.monotonic() > deadline:
            result.limit(LimitCode.TIME, "document analysis time limit reached")
            break
        _analyze_one(result, obj, deadline)
    return result


def _analyze_one(result: EngineResult, obj: ScanObject, deadline: float) -> None:
    kind = obj.identity.format_id
    try:
        if kind == "ooxml_encrypted":
            _mark_encrypted(result, obj)
        elif kind in OOXML_FORMATS:
            _ooxml(result, obj)
            _macros(result, obj)
        elif kind in ODF_FORMATS:
            _odf(result, obj)
        elif kind == "pdf":
            _pdf(result, obj, deadline)
        elif kind == "rtf":
            _rtf(result, obj)
        elif kind == "svg":
            _svg(result, obj)
        else:
            _ole(result, obj)
    except MemoryError:
        result.limit(LimitCode.SIZE, f"{_label(obj)}: too large for structural analysis")
    except Exception as exc:  # parsers raise arbitrary types on malformed input
        result.limit(LimitCode.CORRUPT, f"{_label(obj)}: {type(exc).__name__} while parsing")


def _label(obj: ScanObject) -> str:
    return obj.display or obj.identity.label


def _mark_encrypted(result: EngineResult, obj: ScanObject) -> None:
    result.limit(LimitCode.ENCRYPTED, f"{_label(obj)} is password-protected")
    if obj.depth == 0:
        result.encrypted = True


def _has_executable_extension(name: str) -> bool:
    return extension_of(name) in EXECUTABLE_EXTENSIONS


# --- Office macros ---------------------------------------------------------


def _macros(result: EngineResult, obj: ScanObject) -> None:
    from oletools.olevba import VBA_Parser, VBA_Scanner

    data = obj.path.read_bytes()
    # The name is only used in olevba's messages; ``data`` prevents file access.
    parser = VBA_Parser("document", data=data, disable_pcode=True)
    try:
        if not parser.detect_vba_macros():
            return
        code = "\n".join(
            text if isinstance(text, str) else text.decode("utf-8", "replace")
            for _file, _stream, _name, text in parser.extract_all_macros()
        )
    finally:
        parser.close()
    result.add(
        "Document.Macros",
        FindingKind.WARNING,
        f"Contains macros ({len(code.splitlines())} lines)",
        category="macro",
        object_path=obj.display,
    )
    triggers: set[str] = set()
    risky: set[str] = set()
    for kind, keyword, _description in VBA_Scanner(code).scan():
        if kind == "AutoExec":
            triggers.add(keyword)
        elif kind == "Suspicious" and keyword.lower() in _RISKY_MACRO_KEYWORDS:
            risky.add(keyword)
    if triggers and risky:
        result.add(
            "Document.SuspiciousAutoMacro",
            FindingKind.HEURISTIC,
            f"Runs automatically ({', '.join(sorted(triggers)[:3])}) and uses "
            f"{', '.join(sorted(risky)[:6])}",
            category="macro",
            object_path=obj.display,
        )
    elif triggers or risky:
        result.add(
            "Document.MacroCapabilities",
            FindingKind.WARNING,
            f"Macro keywords: {', '.join(sorted(triggers | risky)[:8])}",
            category="macro",
            object_path=obj.display,
        )


# --- OLE -------------------------------------------------------------------


def _ole(result: EngineResult, obj: ScanObject) -> None:
    import olefile

    if obj.identity.format_id != "msi" and _is_encrypted_office(obj.path):
        _mark_encrypted(result, obj)
        return
    with olefile.OleFileIO(str(obj.path)) as ole:
        for entry in ole.listdir(streams=True, storages=False):
            name = entry[-1]
            if name.lower() == "\x01ole10native":
                _ole_native(result, obj, ole.openstream(entry).read(_MAX_PART_BYTES))
        if ole.parsing_issues:
            result.metadata.setdefault("ole_parsing_issues", str(len(ole.parsing_issues)))
    if obj.identity.format_id != "msi":
        _macros(result, obj)


def _is_encrypted_office(path: Path) -> bool:
    from oletools import crypto

    with contextlib.suppress(Exception):
        return bool(crypto.is_encrypted(str(path)))
    return False


def _ole_native(result: EngineResult, obj: ScanObject, data: bytes) -> None:
    from oletools.oleobj import OleNativeStream

    native = OleNativeStream(bindata=data)
    names = [str(n) for n in (native.filename, native.src_path, native.temp_path) if n]
    if any(_has_executable_extension(name) for name in names):
        result.add(
            "Document.EmbeddedExecutable",
            FindingKind.HEURISTIC,
            f"Embeds a runnable file (.{next(extension_of(n) for n in names if extension_of(n))})",
            category="embedded-file",
            object_path=obj.display,
        )
    else:
        result.add(
            "Document.EmbeddedFile",
            FindingKind.WARNING,
            "Contains an embedded file",
            category="embedded-file",
            object_path=obj.display,
        )


# --- OOXML and ODF ---------------------------------------------------------


def _read_part(archive: zipfile.ZipFile, name: str) -> bytes:
    with archive.open(name) as part:
        return part.read(_MAX_PART_BYTES)


def _ooxml(result: EngineResult, obj: ScanObject) -> None:
    from defusedxml import ElementTree

    with zipfile.ZipFile(obj.path) as archive:
        for name in archive.namelist():
            if name.endswith(".rels"):
                root = ElementTree.fromstring(_read_part(archive, name))
                for relation in root:
                    if relation.get("TargetMode") == "External":
                        _external_relation(
                            result,
                            obj,
                            relation.get("Type", "").rsplit("/", 1)[-1],
                            relation.get("Target", ""),
                        )
            elif name.startswith("word/") and name.endswith(".xml"):
                text = _read_part(archive, name)
                if re.search(rb"instrText[^>]*>[^<]*\bDDEAUTO\b", text):
                    result.add(
                        "Document.DdeAuto",
                        FindingKind.HEURISTIC,
                        "Contains a DDEAUTO field, which can start programs",
                        category="dde",
                        object_path=obj.display,
                    )


def _external_relation(result: EngineResult, obj: ScanObject, kind: str, target: str) -> None:
    if kind == "hyperlink":
        return  # ordinary links are not an indicator
    remote = target.lower().startswith(("http:", "https:", "ftp:", "file:", "\\\\", "mhtml:"))
    risky = remote and kind in ("attachedTemplate", "oleObject", "frame", "externalLinkPath")
    # Local templates are routine; a remote one is the "template injection" technique.
    result.add(
        "Document.RemoteTemplateOrObject" if risky else "Document.ExternalReference",
        FindingKind.HEURISTIC
        if risky and kind in ("attachedTemplate", "oleObject")
        else FindingKind.WARNING,
        f"Loads external content ({kind}) from {_defang(target)}",
        category="external-reference",
        object_path=obj.display,
    )


def _defang(url: str) -> str:
    """Make a URL unclickable and drop its query, which may identify the recipient."""
    base = url.split("?", 1)[0].split("#", 1)[0][:120]
    return base.replace("http", "hxxp").replace(".", "[.]")


def _odf(result: EngineResult, obj: ScanObject) -> None:
    with zipfile.ZipFile(obj.path) as archive:
        names = archive.namelist()
        manifest = (
            _read_part(archive, "META-INF/manifest.xml") if "META-INF/manifest.xml" in names else b""
        )
        if b"encryption-data" in manifest:
            _mark_encrypted(result, obj)
            return
        if any(
            n.startswith(("Basic/", "Scripts/")) and not n.endswith(("/", "script-lc.xml"))
            for n in names
        ):
            result.add(
                "Document.Macros",
                FindingKind.WARNING,
                "Contains OpenDocument macros or scripts",
                category="macro",
                object_path=obj.display,
            )


# --- RTF -------------------------------------------------------------------


def _rtf(result: EngineResult, obj: ScanObject) -> None:
    from oletools.rtfobj import RtfObjParser

    parser = RtfObjParser(obj.path.read_bytes())
    parser.parse()
    for item in parser.objects:
        class_name = (item.class_name or b"").decode("latin-1", "replace")
        filename = str(item.filename or "") if item.is_package else ""
        if class_name.lower().startswith("equation."):
            result.add(
                "Document.EquationObject",
                FindingKind.HEURISTIC,
                "Embeds an Equation Editor object, a component abused by known exploits",
                category="embedded-object",
                object_path=obj.display,
            )
        elif filename and _has_executable_extension(filename):
            result.add(
                "Document.EmbeddedExecutable",
                FindingKind.HEURISTIC,
                f"Embeds a runnable file (.{extension_of(filename)})",
                category="embedded-file",
                object_path=obj.display,
            )
        else:
            result.add(
                "Document.EmbeddedObject",
                FindingKind.WARNING,
                f"Embedded object {class_name[:60] or '(unnamed)'}",
                category="embedded-object",
                object_path=obj.display,
            )


# --- SVG -------------------------------------------------------------------


def _svg(result: EngineResult, obj: ScanObject) -> None:
    with obj.path.open("rb") as handle:
        text = handle.read(_MAX_PART_BYTES)
    if re.search(rb"<script\b|\son(load|click|error)\s*=|javascript:", text, re.IGNORECASE):
        result.add(
            "Svg.ActiveContent",
            FindingKind.WARNING,
            "The image contains script or event handlers",
            category="script",
            object_path=obj.display,
        )


# --- PDF -------------------------------------------------------------------


def _pdf(result: EngineResult, obj: ScanObject, deadline: float) -> None:
    from pypdf import PdfReader
    from pypdf.errors import PyPdfError

    found: set[str] = set()
    try:
        reader = PdfReader(str(obj.path), strict=False)
        if reader.is_encrypted and not reader.decrypt(""):
            _mark_encrypted(result, obj)
            return
        numbers = {
            number for table in reader.xref.values() for number in table if number > 0
        } | set(reader.xref_objStm)
        complete = _walk_pdf(reader, sorted(numbers), found, deadline)
        if not complete:
            result.limit(LimitCode.TIME, f"{_label(obj)}: not every PDF object was inspected")
        if obj.depth == 0:
            result.metadata["pdf_objects"] = str(len(numbers))
    except (PyPdfError, ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
        result.limit(LimitCode.CORRUPT, f"{_label(obj)}: damaged PDF structure")
        found |= _pdf_keywords(obj.path)
    _judge_pdf(result, obj, found)


def _walk_pdf(reader: Any, numbers: list[int], found: set[str], deadline: float) -> bool:
    from pypdf.generic import IndirectObject

    for index, number in enumerate(numbers):
        if index >= _MAX_PDF_OBJECTS or time.monotonic() > deadline:
            return False
        try:
            item = reader.get_object(IndirectObject(number, 0, reader))
        except Exception:  # one unreadable object must not hide the others
            found.add("UnreadableObject")
            continue
        _collect_pdf(item, found, 0)
    _collect_pdf(reader.trailer, found, 0)
    return True


def _collect_pdf(value: Any, found: set[str], depth: int) -> None:
    from pypdf.generic import IndirectObject

    if depth > 20 or isinstance(value, IndirectObject):
        return  # referenced objects are visited on their own
    if isinstance(value, dict):
        for key in value:
            if key in _PDF_KEYS:
                found.add(_PDF_KEYS[key])
            child = value.raw_get(key) if hasattr(value, "raw_get") else value[key]
            if key in ("/S", "/Type", "/Subtype") and str(child) in _PDF_KEYS:
                found.add(_PDF_KEYS[str(child)])
            _collect_pdf(child, found, depth + 1)
    elif isinstance(value, list):
        for child in list.__iter__(value):
            _collect_pdf(child, found, depth + 1)


def _pdf_keywords(path: Path) -> set[str]:
    """Fallback for files whose structure cannot be parsed."""
    with path.open("rb") as handle:
        data = handle.read(_MAX_PART_BYTES)
    return {
        label
        for key, label in _PDF_KEYS.items()
        if re.search(re.escape(key.encode()) + rb"(?![A-Za-z])", data)
    }


def _judge_pdf(result: EngineResult, obj: ScanObject, found: set[str]) -> None:
    automatic = found & {"OpenAction", "AdditionalActions"}
    if "Launch" in found:
        result.add(
            "Pdf.LaunchAction",
            FindingKind.HEURISTIC,
            "Contains an action that starts an external program",
            category="pdf-action",
            object_path=obj.display,
        )
    if "JavaScript" in found:
        result.add(
            "Pdf.AutomaticJavaScript" if automatic else "Pdf.JavaScript",
            FindingKind.HEURISTIC if automatic else FindingKind.WARNING,
            "JavaScript runs automatically when the document is opened"
            if automatic
            else "Contains JavaScript",
            category="pdf-script",
            object_path=obj.display,
        )
    for label, text in (
        ("EmbeddedFile", "Contains attached files"),
        ("RichMedia", "Contains rich media"),
        ("XFA", "Contains an XFA form"),
        ("RemoteGoTo", "Refers to another document"),
        ("SubmitForm", "Can submit form data"),
    ):
        if label in found:
            result.add(
                f"Pdf.{label}",
                FindingKind.WARNING,
                text,
                category="pdf-feature",
                object_path=obj.display,
            )
    if "UnreadableObject" in found:
        result.limit(LimitCode.CORRUPT, f"{_label(obj)}: some PDF objects are unreadable")


class DocumentScanner(SandboxedScanner):
    name = ENGINE_NAME
    task = "document"

    def select(self, request: ScanRequest) -> list[ScanObject]:
        return [
            obj
            for obj in request.objects
            if has_analyzer(obj.identity.format_id, Analyzer.DOCUMENT)
            # The macro project of an OOXML file is analysed with its parent.
            and not (
                obj.container in DOCUMENT_CONTAINERS and obj.display.endswith("vbaProject.bin")
            )
        ]
