"""Every engine through the real sandbox, with a protocol-accurate fake clamd."""

import pytest

from app.scanners.base import EngineStatus, FindingKind, LimitCode
from app.services.verdict_service import Coverage, Verdict
from tests.fixtures import samples


def names(outcome, kind=None):
    return {f.name for r in outcome.results for f in r.findings if kind in (None, f.kind)}


def limits(outcome):
    return {item.code for r in outcome.results for item in r.limitations}


def engine(outcome, name):
    return next(r for r in outcome.results if r.engine == name)


@pytest.mark.parametrize(
    ("name", "content", "format_id"),
    [
        ("notes.txt", b"just text\n", "text"),
        ("data.csv", b"a,b\n1,2\n", "csv"),
        ("photo.png", samples.png(), "png"),
        ("paper.pdf", samples.pdf(), "pdf"),
        ("letter.docx", samples.word_document(), "docx"),
        ("table.xlsx", samples.excel_workbook(), "xlsx"),
        ("files.zip", samples.zip_of({"a.txt": "a", "b/c.txt": "c"}), "zip"),
        ("files.tar.gz", samples.tar_of({"a.txt": b"a"}, mode="w:gz"), "gzip"),
        ("log.gz", samples.gz_of(b"line\n" * 10), "gzip"),
        ("script.py", b"print('hi')\n", "python"),
        ("prog.exe", samples.minimal_pe(), "pe"),
        ("tool", samples.minimal_elf(5), "elf"),
        ("tool.dylib", samples.minimal_macho(), "macho"),
        ("old.doc", samples.word_97(), "ole_doc"),
        ("old.xls", samples.excel_97(), "ole_xls"),
        ("text.odt", samples.open_document(), "odt"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_benign_files_have_no_detections(scan, name, content, format_id):
    outcome = await scan(name, content)
    assert outcome.identity.format_id == format_id
    assert outcome.decision.verdict is Verdict.NO_THREATS, outcome.decision
    assert outcome.decision.coverage is Coverage.COMPLETE
    assert not names(outcome, FindingKind.CONFIRMED) | names(outcome, FindingKind.HEURISTIC)


async def test_eicar_is_detected_by_both_signature_engines(scan):
    outcome = await scan("test.com", samples.eicar())
    assert outcome.decision.verdict is Verdict.MALICIOUS
    assert outcome.decision.reasons == ["confirmed:clamav", "confirmed:yara"]


async def test_eicar_in_nested_archive_is_located(scan):
    outcome = await scan("a.zip", samples.nested_zip(3, samples.eicar()))
    finding = engine(outcome, "yara").findings[0]
    assert outcome.decision.verdict is Verdict.MALICIOUS
    assert finding.object_path == "level2.zip → level1.zip → leaf.txt"


@pytest.mark.parametrize("aes", [True, False])
async def test_encrypted_archive(scan, aes):
    content = (
        samples.encrypted_zip({"a.txt": b"hidden"})
        if aes
        else set_zip_encryption_flag(samples.zip_of({"a.txt": "hidden"}))
    )
    outcome = await scan("locked.zip", content)
    assert outcome.decision.verdict is Verdict.ENCRYPTED


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("locked.docx", samples.ole_file({"EncryptedPackage": b"x", "EncryptionInfo": b"x"})),
        (
            "locked.odt",
            samples.open_document({"META-INF/manifest.xml": "<manifest:encryption-data/>"}),
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_encrypted_documents(scan, name, content):
    outcome = await scan(name, content)
    assert outcome.decision.verdict is Verdict.ENCRYPTED, outcome.decision


@pytest.mark.parametrize("readable", [None, samples.PLAIN_MACRO], ids=["all", "some"])
async def test_unreadable_macros_are_not_called_clean(scan, readable):
    outcome = await scan("damaged.doc", samples.word_97(readable, damaged_macro=True))
    assert "Document.Macros" in names(outcome)
    assert outcome.decision.verdict is Verdict.PARTIAL, outcome.decision


async def test_macho_metadata(scan):
    details = engine(await scan("tool.dylib", samples.minimal_macho()), "executable").metadata
    assert "libSystem.B.dylib" in details["imported_libraries"]


def set_zip_encryption_flag(data: bytes) -> bytes:
    """Mark the only entry as traditionally encrypted in both of its headers."""
    raw = bytearray(data)
    raw[6] |= 1
    central = raw.index(b"PK\x01\x02")
    raw[central + 8] |= 1
    return bytes(raw)


async def test_partly_encrypted_archive_is_partial(scan):
    outcome = await scan("mixed.zip", samples.mixed_zip())
    assert outcome.decision.verdict is Verdict.PARTIAL
    assert LimitCode.ENCRYPTED in limits(outcome)


async def test_corrupted_files_are_partial(scan):
    archive = samples.zip_of({"a.txt": "a" * 5000, "b.txt": "b" * 5000}, stored=True)
    for name, content in {
        "broken.zip": archive[:6000],
        "broken.pdf": b"%PDF-1.7\ngarbage without structure",
        "broken.exe": samples.minimal_pe()[:100],
        "broken.docx": samples.word_document()[:3000],
    }.items():
        outcome = await scan(name, content)
        assert outcome.decision.verdict is Verdict.PARTIAL, name
        assert LimitCode.CORRUPT in limits(outcome), name


async def test_unknown_and_empty_files_are_not_called_clean(scan):
    assert (await scan("x.xyz", samples.unknown_binary())).decision.verdict is Verdict.UNSUPPORTED
    assert (await scan("x.txt", b"")).decision.verdict is Verdict.UNSUPPORTED


async def test_extension_mismatch_is_only_a_warning(scan):
    outcome = await scan("invoice.pdf", samples.png())
    assert "FileType.ExtensionMismatch" in names(outcome, FindingKind.WARNING)
    assert outcome.decision.verdict is Verdict.NO_THREATS


async def test_path_traversal_is_contained_and_reported(scan, tmp_path):
    outcome = await scan(
        "slip.zip", samples.zip_of({"../../escaped.txt": "x", "..\\..\\win.txt": "x", "ok": "x"})
    )
    assert "Archive.PathTraversal" in names(outcome, FindingKind.HEURISTIC)
    assert outcome.decision.verdict is Verdict.SUSPICIOUS
    assert not list(tmp_path.rglob("escaped.txt")) + list(tmp_path.parent.glob("escaped.txt"))


async def test_links_in_archives_are_not_followed(scan):
    outcome = await scan(
        "links.tar", samples.tar_of({"a.txt": b"a"}, links={"passwd": "/etc/passwd"})
    )
    assert "Archive.ExternalLink" in names(outcome, FindingKind.WARNING)
    assert engine(outcome, "archive").metadata["extracted"] == "1"


@pytest.mark.parametrize(
    ("name", "content", "finding", "verdict"),
    [
        ("js.pdf", samples.pdf_with_auto_javascript(), "Pdf.AutomaticJavaScript", "suspicious"),
        ("launch.pdf", samples.pdf([b"<< /S /Launch >>"]), "Pdf.LaunchAction", "suspicious"),
        ("plain-js.pdf", samples.pdf([b"<< /S /JavaScript >>"]), "Pdf.JavaScript", "no_threats"),
        (
            "remote.docx",
            samples.word_with_relation("attachedTemplate", "http://example.invalid/t.dotm"),
            "Document.RemoteTemplateOrObject",
            "suspicious",
        ),
        ("dde.docx", samples.word_with_dde(), "Document.DdeAuto", "suspicious"),
        ("equation.rtf", samples.rtf_with_equation(), "Document.EquationObject", "suspicious"),
        (
            "auto.doc",
            samples.word_97(samples.HARMLESS_AUTO_MACRO),
            "Document.SuspiciousAutoMacro",
            "suspicious",
        ),
        (
            "auto.docm",
            samples.word_with_macro(samples.HARMLESS_AUTO_MACRO),
            "Document.SuspiciousAutoMacro",
            "suspicious",
        ),
        (
            "plain.docm",
            samples.word_with_macro(samples.PLAIN_MACRO),
            "Document.Macros",
            "no_threats",
        ),
        (
            "embedded.doc",
            samples.ole_file(
                {"WordDocument": b"x", "\x01Ole10Native": samples.ole_package("a.exe")}
            ),
            "Document.EmbeddedExecutable",
            "suspicious",
        ),
        (
            "embedded-text.doc",
            samples.ole_file(
                {"WordDocument": b"x", "\x01Ole10Native": samples.ole_package("a.txt")}
            ),
            "Document.EmbeddedFile",
            "no_threats",
        ),
        (
            "macro.odt",
            samples.open_document({"Basic/Standard/Module1.xml": "<script/>"}),
            "Document.Macros",
            "no_threats",
        ),
        ("x4.xls", samples.excel_97(macro_sheet=True), "Document.Excel4Macros", "no_threats"),
        (
            "x4-auto.xls",
            samples.excel_97(macro_sheet=True, auto_open=True),
            "Document.Excel4AutoMacro",
            "suspicious",
        ),
        (
            "x4-hidden.xls",
            samples.excel_97(macro_sheet=True, hidden=True),
            "Document.Excel4AutoMacro",
            "suspicious",
        ),
        (
            "x4.xlsm",
            samples.excel_with_macro_sheet(auto_open=False),
            "Document.Excel4Macros",
            "no_threats",
        ),
        (
            "x4-auto.xlsm",
            samples.excel_with_macro_sheet(auto_open=True),
            "Document.Excel4AutoMacro",
            "suspicious",
        ),
        ("active.svg", samples.svg_with_script(), "Svg.ActiveContent", "no_threats"),
        ("rwx.exe", samples.minimal_pe(0xE0000020), "Pe.WritableCode", "no_threats"),
        ("rwx.elf", samples.minimal_elf(7), "Elf.WritableCode", "no_threats"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_static_analysis_findings(scan, name, content, finding, verdict):
    outcome = await scan(name, content)
    assert finding in names(outcome)
    assert outcome.decision.verdict == verdict, outcome.decision


async def test_ordinary_hyperlinks_are_ignored(scan):
    outcome = await scan("l.docx", samples.word_with_relation("hyperlink", "https://example.com"))
    assert not names(outcome)


async def test_heuristic_yara_rules_never_confirm(scan):
    script = b"powershell -w hidden -enc " + b"QUJD" * 30
    outcome = await scan("run.bat", script)
    assert "Heuristic_PowerShell_Encoded_Hidden" in names(outcome, FindingKind.HEURISTIC)
    assert outcome.decision.verdict is Verdict.SUSPICIOUS


async def test_engines_that_do_not_apply_are_marked_skipped(scan):
    outcome = await scan("a.txt", b"text")
    for name in ("document", "executable", "archive"):
        assert engine(outcome, name).status is EngineStatus.SKIPPED


async def test_member_without_analyzer_makes_archive_partial(scan):
    dos_program = b"MZ" + b"\x01" * 200
    outcome = await scan("a.zip", samples.zip_of({"old.exe": dos_program}))
    assert outcome.decision.verdict is Verdict.PARTIAL
    assert LimitCode.NO_DEEP_ANALYSIS in limits(outcome)
