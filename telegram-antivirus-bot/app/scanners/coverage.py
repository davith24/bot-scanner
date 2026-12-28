"""File format table.

Single source of truth for format detection, engine routing and the published
coverage matrix (``scripts/generate_coverage_matrix.py``).
"""

from dataclasses import dataclass
from enum import StrEnum


class Family(StrEnum):
    WINDOWS = "Windows"
    UNIX = "Linux / macOS"
    DOCUMENT = "Documents"
    ARCHIVE = "Archives"
    SOURCE = "Source code and text"
    MOBILE = "Mobile applications"
    MEDIA = "Media"
    OTHER = "Other"


class Analyzer(StrEnum):
    DOCUMENT = "document"
    EXECUTABLE = "executable"
    ARCHIVE = "archive"


@dataclass(frozen=True, slots=True)
class Format:
    id: str
    label: str
    mime: str
    family: Family
    extensions: tuple[str, ...]
    analyzers: frozenset[Analyzer] = frozenset()
    # A gap means the format needs structural analysis that no engine of ours
    # performs, so a scan without findings is reported as partial.
    gap: str = ""
    notes: str = ""


_DOC = frozenset({Analyzer.DOCUMENT})
_EXE = frozenset({Analyzer.EXECUTABLE})
_ARC = frozenset({Analyzer.ARCHIVE})
_DOC_ARC = _DOC | _ARC

_OCTET = "application/octet-stream"
_OOXML = "application/vnd.openxmlformats-officedocument."
_ODF = "application/vnd.oasis.opendocument."
_NO_EMULATION = "Static metadata only; packed code is not unpacked or emulated by this engine"
_LOCKED = "Password-protected content cannot be inspected"

FORMATS: tuple[Format, ...] = (
    # --- Windows
    Format("pe", "Windows PE executable", "application/vnd.microsoft.portable-executable",
           Family.WINDOWS, ("exe", "dll", "sys", "scr", "ocx", "cpl", "efi"), _EXE,
           notes=_NO_EMULATION),
    Format("dos_mz", "DOS / 16-bit executable", "application/x-dosexec", Family.WINDOWS,
           ("exe", "com"), gap="No structural analysis for 16-bit executables"),
    Format("dos_com", "DOS COM program", "application/x-dosexec", Family.WINDOWS, ("com",),
           gap="COM files have no header; identified by extension only"),
    Format("msi", "Windows Installer package", "application/x-msi", Family.WINDOWS,
           ("msi", "msp"), _DOC,
           gap="Installer tables and custom actions are not evaluated"),
    Format("lnk", "Windows shortcut", "application/x-ms-shortcut", Family.WINDOWS, ("lnk",),
           notes="Signature engines only"),
    Format("batch", "Windows batch script", "text/x-msdos-batch", Family.WINDOWS, ("bat", "cmd"),
           notes="Signature and heuristic rules only; scripts are never run"),
    Format("powershell", "PowerShell script", "text/x-powershell", Family.WINDOWS,
           ("ps1", "psm1", "psd1"), notes="Signature and heuristic rules only"),
    Format("vbscript", "VBScript", "text/vbscript", Family.WINDOWS, ("vbs", "vbe", "wsf", "hta"),
           notes="Signature and heuristic rules only"),
    # --- Linux and macOS
    Format("elf", "ELF binary", "application/x-elf", Family.UNIX, ("so", "elf", "ko", "o", "bin"),
           _EXE, notes=_NO_EMULATION),
    Format("macho", "Mach-O binary", "application/x-mach-binary", Family.UNIX,
           ("macho", "dylib", "bundle"), _EXE, notes=_NO_EMULATION),
    Format("shell", "Shell script", "text/x-shellscript", Family.UNIX, ("sh", "bash", "zsh"),
           notes="Signature and heuristic rules only; .app bundles arrive as ZIP archives"),
    Format("dmg", "Apple disk image", "application/x-apple-diskimage", Family.UNIX, ("dmg",),
           gap="Only ClamAV looks inside disk images"),
    Format("xar", "macOS installer package", "application/x-xar", Family.UNIX, ("pkg", "xar"),
           _ARC, notes="Contents are extracted; install scripts are never run"),
    Format("deb", "Debian package", "application/vnd.debian.binary-package", Family.UNIX,
           ("deb",), _ARC),
    Format("rpm", "RPM package", "application/x-rpm", Family.UNIX, ("rpm",), _ARC),
    # --- Documents
    Format("pdf", "PDF document", "application/pdf", Family.DOCUMENT, ("pdf",), _DOC,
           notes=_LOCKED),
    Format("ole_doc", "Word 97-2003 document", "application/msword", Family.DOCUMENT,
           ("doc", "dot"), _DOC, notes=_LOCKED),
    Format("ole_xls", "Excel 97-2003 workbook", "application/vnd.ms-excel", Family.DOCUMENT,
           ("xls", "xlt", "xla"), _DOC, notes=_LOCKED),
    Format("ole_ppt", "PowerPoint 97-2003 presentation", "application/vnd.ms-powerpoint",
           Family.DOCUMENT, ("ppt", "pps", "pot"), _DOC, notes=_LOCKED),
    Format("ole", "OLE compound file", "application/x-ole-storage", Family.DOCUMENT, (), _DOC),
    Format("ooxml_encrypted", "Password-protected Office document", "application/encrypted",
           Family.DOCUMENT, ("docx", "docm", "xlsx", "xlsm", "xlsb", "pptx", "pptm"), _DOC,
           notes=_LOCKED),
    Format("docx", "Word document", _OOXML + "wordprocessingml.document", Family.DOCUMENT,
           ("docx", "docm", "dotx", "dotm"), _DOC_ARC),
    Format("xlsx", "Excel workbook", _OOXML + "spreadsheetml.sheet", Family.DOCUMENT,
           ("xlsx", "xlsm", "xltx", "xltm", "xlsb", "xlam"), _DOC_ARC),
    Format("pptx", "PowerPoint presentation", _OOXML + "presentationml.presentation",
           Family.DOCUMENT, ("pptx", "pptm", "ppsx", "ppsm", "potx", "potm"), _DOC_ARC),
    Format("odt", "OpenDocument text", _ODF + "text", Family.DOCUMENT, ("odt", "ott"), _DOC_ARC),
    Format("ods", "OpenDocument spreadsheet", _ODF + "spreadsheet", Family.DOCUMENT,
           ("ods", "ots"), _DOC_ARC),
    Format("odp", "OpenDocument presentation", _ODF + "presentation", Family.DOCUMENT,
           ("odp", "otp"), _DOC_ARC),
    Format("rtf", "Rich Text Format", "application/rtf", Family.DOCUMENT, ("rtf", "doc"), _DOC),
    Format("csv", "CSV data", "text/csv", Family.DOCUMENT, ("csv", "tsv"),
           notes="Spreadsheet formulas in cells are not evaluated"),
    Format("text", "Plain text", "text/plain", Family.DOCUMENT, ("txt", "log", "md", "ini", "cfg")),
    # --- Archives
    Format("zip", "ZIP archive", "application/zip", Family.ARCHIVE, ("zip",), _ARC,
           notes=_LOCKED),
    Format("rar", "RAR archive", "application/vnd.rar", Family.ARCHIVE, ("rar",), _ARC,
           notes=_LOCKED + "; multi-volume sets are incomplete"),
    Format("7z", "7-Zip archive", "application/x-7z-compressed", Family.ARCHIVE, ("7z",), _ARC,
           notes=_LOCKED),
    Format("tar", "TAR archive", "application/x-tar", Family.ARCHIVE, ("tar",), _ARC),
    Format("gzip", "Gzip data", "application/gzip", Family.ARCHIVE, ("gz", "tgz", "svgz"), _ARC),
    Format("bzip2", "Bzip2 data", "application/x-bzip2", Family.ARCHIVE, ("bz2", "tbz2", "tbz"),
           _ARC),
    Format("xz", "XZ data", "application/x-xz", Family.ARCHIVE, ("xz", "txz"), _ARC),
    Format("zstd", "Zstandard data", "application/zstd", Family.ARCHIVE, ("zst",), _ARC),
    Format("cab", "Microsoft Cabinet", "application/vnd.ms-cab-compressed", Family.ARCHIVE,
           ("cab",), _ARC),
    Format("iso", "ISO 9660 image", "application/x-iso9660-image", Family.ARCHIVE, ("iso",), _ARC),
    Format("cpio", "CPIO archive", "application/x-cpio", Family.ARCHIVE, ("cpio",), _ARC),
    # --- Source code
    Format("python", "Python source", "text/x-python", Family.SOURCE, ("py", "pyw")),
    Format("javascript", "JavaScript source", "text/javascript", Family.SOURCE,
           ("js", "mjs", "cjs", "jse")),
    Format("typescript", "TypeScript source", "text/x-typescript", Family.SOURCE, ("ts", "tsx")),
    Format("php", "PHP source", "text/x-php", Family.SOURCE, ("php", "phtml")),
    Format("html", "HTML document", "text/html", Family.SOURCE, ("html", "htm", "xhtml")),
    Format("css", "CSS stylesheet", "text/css", Family.SOURCE, ("css",)),
    Format("java", "Java source", "text/x-java", Family.SOURCE, ("java",)),
    Format("java_class", "Java class file", "application/java-vm", Family.SOURCE, ("class",),
           notes="Signature engines only; bytecode is not analysed"),
    Format("jar", "Java archive", "application/java-archive", Family.SOURCE, ("jar", "war", "ear"),
           _ARC, notes="Classes are signature-scanned; bytecode is not analysed"),
    Format("c", "C / C++ source", "text/x-c", Family.SOURCE,
           ("c", "h", "cpp", "hpp", "cc", "cxx")),
    Format("csharp", "C# source", "text/x-csharp", Family.SOURCE, ("cs",)),
    Format("json", "JSON data", "application/json", Family.SOURCE, ("json",)),
    Format("xml", "XML document", "application/xml", Family.SOURCE, ("xml", "xsl", "xsd")),
    Format("yaml", "YAML document", "application/yaml", Family.SOURCE, ("yaml", "yml")),
    Format("source", "Source code", "text/plain", Family.SOURCE,
           ("go", "rs", "rb", "pl", "lua", "sql", "kt", "swift", "r", "scala", "toml")),
    # --- Mobile
    Format("apk", "Android package", "application/vnd.android.package-archive", Family.MOBILE,
           ("apk",), _ARC, notes="DEX code is signature-scanned; permissions are not evaluated"),
    Format("aab", "Android App Bundle", "application/x-authorware-bin", Family.MOBILE, ("aab",),
           _ARC, notes="DEX code is signature-scanned; permissions are not evaluated"),
    Format("ipa", "iOS application archive", "application/x-ios-app", Family.MOBILE, ("ipa",),
           _ARC, notes="App Store binaries are encrypted by Apple and cannot be fully inspected"),
    # --- Media
    Format("jpeg", "JPEG image", "image/jpeg", Family.MEDIA, ("jpg", "jpeg", "jfif")),
    Format("png", "PNG image", "image/png", Family.MEDIA, ("png",)),
    Format("gif", "GIF image", "image/gif", Family.MEDIA, ("gif",)),
    Format("svg", "SVG image", "image/svg+xml", Family.MEDIA, ("svg",), _DOC),
    Format("webp", "WebP image", "image/webp", Family.MEDIA, ("webp",)),
    Format("bmp", "BMP image", "image/bmp", Family.MEDIA, ("bmp",)),
    Format("tiff", "TIFF image", "image/tiff", Family.MEDIA, ("tif", "tiff")),
    Format("mp3", "MP3 audio", "audio/mpeg", Family.MEDIA, ("mp3",)),
    Format("ogg", "Ogg media", "application/ogg", Family.MEDIA, ("ogg", "oga", "ogv", "opus")),
    Format("wav", "WAV audio", "audio/wav", Family.MEDIA, ("wav",)),
    Format("mp4", "MP4 video", "video/mp4", Family.MEDIA, ("mp4", "m4a", "m4v")),
    Format("mov", "QuickTime video", "video/quicktime", Family.MEDIA, ("mov", "qt")),
    Format("avi", "AVI video", "video/x-msvideo", Family.MEDIA, ("avi",)),
    Format("mkv", "Matroska / WebM video", "video/x-matroska", Family.MEDIA, ("mkv", "webm")),
    # --- Fallbacks
    Format("empty", "Empty file", "application/x-empty", Family.OTHER, (),
           gap="There is no content to scan"),
    Format("unknown", "Unidentified binary data", _OCTET, Family.OTHER, (),
           gap="Format not recognised; generic signature checks only"),
)  # fmt: skip

BY_ID: dict[str, Format] = {fmt.id: fmt for fmt in FORMATS}

_EXTENSION_MAP: dict[str, frozenset[str]] = {}
for _fmt in FORMATS:
    for _ext in _fmt.extensions:
        _EXTENSION_MAP[_ext] = _EXTENSION_MAP.get(_ext, frozenset()) | {_fmt.id}

# Formats that are plain text and cannot be told apart reliably by content.
TEXT_FORMATS = frozenset(
    {f.id for f in FORMATS if f.family is Family.SOURCE and not f.analyzers and not f.gap}
    | {"batch", "powershell", "vbscript", "shell", "csv", "text", "svg"}
)
OOXML_FORMATS = frozenset({"docx", "xlsx", "pptx"})
ODF_FORMATS = frozenset({"odt", "ods", "odp"})
DOCUMENT_CONTAINERS = OOXML_FORMATS | ODF_FORMATS
# Extensions that run code when opened; used to flag disguised filenames.
EXECUTABLE_EXTENSIONS = frozenset(
    [
        "exe",
        "dll",
        "scr",
        "com",
        "bat",
        "cmd",
        "ps1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "hta",
        "msi",
        "lnk",
        "cpl",
        "jar",
        "pif",
        "reg",
    ]
)


def formats_for_extension(extension: str) -> frozenset[str]:
    return _EXTENSION_MAP.get(extension, frozenset())


def has_analyzer(format_id: str, analyzer: Analyzer) -> bool:
    fmt = BY_ID.get(format_id)
    return fmt is not None and analyzer in fmt.analyzers
