import hashlib
import json
import shutil

import pytest

from app.core.config import PROJECT_ROOT, Settings
from app.core.exceptions import EngineProtocolError
from app.scanners.archive import is_absolute_name, is_unsafe_name
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    EngineStatus,
    FileIdentity,
    FindingKind,
    LimitCode,
    ScanObject,
)
from app.scanners.clamav import interpret_reply, parse_version
from app.scanners.coverage import BY_ID, FORMATS
from app.scanners.document import _defang, _macros
from app.scanners.file_type import identify
from app.scanners.yara import RuleError, compile_rules, load_manifest
from app.services.cache_service import cache_key, fingerprint, is_cacheable
from app.services.verdict_service import Coverage, Verdict, decide
from tests.fixtures import samples

REQUIRED = frozenset({"clamav", "yara"})
TEXT = FileIdentity(format_id="text", label="Text", mime="text/plain", size=1)
UNKNOWN = FileIdentity(format_id="unknown", label="?", mime="application/octet-stream", size=1)


def result(engine, status=EngineStatus.COMPLETED, kind=None, encrypted=False):
    item = EngineResult(engine=engine, status=status, encrypted=encrypted)
    if kind:
        item.add("X", kind)
    return item


OK = [result("clamav"), result("yara")]
F = EngineStatus


@pytest.mark.parametrize(
    ("identity", "results", "verdict", "coverage"),
    [
        (TEXT, OK, Verdict.NO_THREATS, Coverage.COMPLETE),
        (UNKNOWN, OK, Verdict.UNSUPPORTED, Coverage.PARTIAL),
        (TEXT, [*OK, result("file_type", kind=FindingKind.WARNING)], Verdict.NO_THREATS,
         Coverage.COMPLETE),
        (TEXT, [*OK, result("document", kind=FindingKind.HEURISTIC)], Verdict.SUSPICIOUS,
         Coverage.COMPLETE),
        (TEXT, [result("clamav", F.ERROR), result("yara", kind=FindingKind.CONFIRMED)],
         Verdict.MALICIOUS, Coverage.PARTIAL),
        (TEXT, [result("clamav", F.UNAVAILABLE), result("yara", F.TIMEOUT)], Verdict.FAILED,
         Coverage.NONE),
        (TEXT, [result("clamav", F.UNAVAILABLE), result("yara", F.TIMEOUT),
                result("document", kind=FindingKind.HEURISTIC)], Verdict.SUSPICIOUS,
         Coverage.NONE),
        (TEXT, [result("clamav", F.SKIPPED), result("yara", F.SKIPPED)], Verdict.FAILED,
         Coverage.NONE),
        (TEXT, [result("yara")], Verdict.PARTIAL, Coverage.PARTIAL),
        (TEXT, [*OK, result("archive", F.PARTIAL, encrypted=True)], Verdict.ENCRYPTED,
         Coverage.PARTIAL),
        (TEXT, [*OK, result("archive", F.PARTIAL)], Verdict.PARTIAL, Coverage.PARTIAL),
        (TEXT, [*OK, result("document", F.ERROR)], Verdict.PARTIAL, Coverage.PARTIAL),
        (UNKNOWN, [result("clamav", F.ERROR), result("yara")], Verdict.PARTIAL, Coverage.PARTIAL),
        (TEXT, [*OK, result("reputation", F.UNAVAILABLE)], Verdict.NO_THREATS, Coverage.COMPLETE),
        (TEXT, [*OK, result("reputation", kind=FindingKind.CONFIRMED)], Verdict.MALICIOUS,
         Coverage.COMPLETE),
        (TEXT, [], Verdict.FAILED, Coverage.NONE),
    ],
)  # fmt: skip
def test_verdict_rules(identity, results, verdict, coverage):
    decision = decide(identity, results, REQUIRED)
    assert (decision.verdict, decision.coverage) == (verdict, coverage)


def test_no_failure_combination_is_ever_clean():
    """Exhaustive: 'no threats' requires every applicable engine to complete."""
    for clamav in EngineStatus:
        for yara in EngineStatus:
            for other in EngineStatus:
                results = [result("clamav", clamav), result("yara", yara), result("pdf", other)]
                clean = decide(TEXT, results, REQUIRED).verdict is Verdict.NO_THREATS
                expected = clamav is yara is EngineStatus.COMPLETED and other in (
                    EngineStatus.COMPLETED,
                    EngineStatus.SKIPPED,
                )
                assert clean == expected, (clamav, yara, other)


def test_clamd_version_parsing():
    engine, signatures, date = parse_version("ClamAV 1.5.5/28219/Mon Dec 28 08:26:00 2026")
    assert (engine, signatures, date.isoformat()) == ("1.5.5", "28219", "2026-12-28T08:26:00+00:00")
    assert parse_version("ClamAV 1.5.5") == ("1.5.5", "", None)
    assert parse_version("ClamAV 1.5.5/1/garbage")[2] is None
    with pytest.raises(EngineProtocolError):
        parse_version("HTTP/1.1 400 Bad Request")


def scan_object(path="x", format_id="text", display="", depth=0):
    fmt = BY_ID[format_id]
    identity = FileIdentity(format_id=format_id, label=fmt.label, mime=fmt.mime)
    return ScanObject(path=path, identity=identity, display=display, depth=depth)


@pytest.mark.parametrize(
    ("reply", "kind", "code"),
    [
        ("stream: OK", None, None),
        ("stream: Win.Trojan.Agent-1 FOUND", FindingKind.CONFIRMED, None),
        ("stream: Heuristics.Phishing.X FOUND", FindingKind.HEURISTIC, None),
        ("stream: Heuristics.Encrypted.Zip FOUND", None, LimitCode.ENCRYPTED),
        ("INSTREAM size limit exceeded. ERROR", None, LimitCode.SIZE),
        ("something unexpected", None, LimitCode.ENGINE_LIMIT),
    ],
)
def test_clamd_replies(reply, kind, code):
    item = EngineResult(engine="clamav")
    interpret_reply(item, scan_object(depth=1, display="m"), reply)
    assert [f.kind for f in item.findings] == ([kind] if kind else [])
    assert [x.code for x in item.limitations] == ([code] if code else [])


def test_unexpected_reply_for_the_upload_is_an_error():
    item = EngineResult(engine="clamav")
    interpret_reply(item, scan_object(), "")
    assert item.status is EngineStatus.ERROR


def test_findings_are_bounded_without_losing_detections():
    item = EngineResult(engine="x")
    for index in range(500):
        item.add(f"w{index}", FindingKind.WARNING)
    item.add("Malware", FindingKind.CONFIRMED)
    item.add("Malware", FindingKind.CONFIRMED)
    assert len(item.findings) == 200
    assert [f.name for f in item.findings if f.kind is FindingKind.CONFIRMED] == ["Malware"]


@pytest.mark.parametrize(
    ("name", "unsafe", "absolute"),
    [
        ("a/b.txt", False, False),
        ("a/../../b", True, False),
        ("..\\b", True, False),
        ("a..b/c", False, False),
        ("/etc/x", False, True),
        ("C:\\x", False, True),
    ],
)
def test_entry_name_checks(name, unsafe, absolute):
    assert (is_unsafe_name(name), is_absolute_name(name)) == (unsafe, absolute)


@pytest.mark.parametrize(
    ("name", "content", "format_id", "mismatch"),
    [
        ("a.jpg", b"\xff\xd8\xff\xe0" + b"\0" * 20, "jpeg", False),
        ("a.exe", b"\xff\xd8\xff\xe0" + b"\0" * 20, "jpeg", True),
        ("A.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x41", "java_class", False),
        ("fat", b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\0" * 40, "macho", False),
        ("a.mov", b"\0\0\0\x14ftypqt  ", "mov", False),
        ("a.mp4", b"\0\0\0\x14ftypisom", "mp4", False),
        ("a.webp", b"RIFF\x10\0\0\0WEBPVP8 ", "webp", False),
        ("a.rar", b"Rar!\x1a\x07\x01\x00", "rar", False),
        ("a.7z", b"7z\xbc\xaf\x27\x1c", "7z", False),
        ("a.deb", b"!<arch>\ndebian-binary", "deb", False),
        ("a.rpm", b"\xed\xab\xee\xdb\x03", "rpm", False),
        ("a.pkg", b"xar!\x00\x1c", "xar", False),
        ("a.dmg", b"\x01" * 600 + b"koly" + b"\0" * 508, "dmg", False),
        ("a.ps1", b"Write-Host hi", "powershell", False),
        ("a.js", b"alert(1)", "javascript", False),
        ("a.txt", b"#!/usr/bin/env python\n", "python", False),
        ("a.html", b"<!DOCTYPE html><html>", "html", False),
        ("a.svg", b"<?xml version='1.0'?><svg/>", "svg", False),
        ("a.com", samples.unknown_binary(), "dos_com", False),
        ("a.pdf", b"\n\n%PDF-1.4", "pdf", False),
        ("a.apk", samples.zip_of({"AndroidManifest.xml": "x"}), "apk", False),
        ("a.aab", samples.zip_of({"BundleConfig.pb": "x"}), "aab", False),
        ("a.ipa", samples.zip_of({"Payload/X.app/Info.plist": "x"}), "ipa", False),
        ("a.jar", samples.zip_of({"META-INF/MANIFEST.MF": "x"}), "jar", False),
        ("a.odt", samples.zip_of({"mimetype": BY_ID["odt"].mime}), "odt", False),
        ("a.docx", samples.zip_of({"x": "x"}), "zip", False),
        ("a.txt", samples.minimal_pe(), "pe", True),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)  # fmt: skip
def test_identification(tmp_path, name, content, format_id, mismatch):
    path = tmp_path / "f"
    path.write_bytes(content)
    identity = identify(path, name)
    assert (identity.format_id, identity.extension_mismatch) == (format_id, mismatch)


def macro_findings(tmp_path, code):
    # olevba also accepts VBA source as text, which avoids a binary fixture.
    path = tmp_path / "macro"
    path.write_text('Attribute VB_Name = "M"\n' + code)
    item = EngineResult(engine="document")
    _macros(item, scan_object(path))
    return {f.name: f.kind for f in item.findings}


def test_macro_rules(tmp_path):
    auto_and_risky = 'Sub AutoOpen()\n  Shell "notepad"\nEnd Sub\n'
    assert macro_findings(tmp_path, auto_and_risky) == {
        "Document.Macros": FindingKind.WARNING,
        "Document.SuspiciousAutoMacro": FindingKind.HEURISTIC,
    }
    only_auto = "Sub AutoOpen()\n  x = 1\nEnd Sub\n"
    assert set(macro_findings(tmp_path, only_auto).values()) == {FindingKind.WARNING}


def test_urls_are_defanged():
    assert _defang("https://evil.example/a?id=me") == "hxxps://evil[.]example/a"


# --- rules --------------------------------------------------------------------


@pytest.fixture
def rules(tmp_path):
    folder = tmp_path / "rules"
    folder.mkdir()

    def write(files, tamper=()):
        hashes = {}
        for name, text in files.items():
            (folder / name).write_text(text)
            hashes[name] = hashlib.sha256(text.encode()).hexdigest()
        for name in tamper:
            (folder / name).write_text("rule Tampered { condition: true }")
        ruleset = {
            "name": "t", "source": "s", "revision": "1", "license": "MIT",
            "trust": "confirmed", "files": hashes,
        }  # fmt: skip
        manifest = {"schema_version": 1, "rulesets": [ruleset]}
        (folder / "manifest.json").write_text(json.dumps(manifest))
        return folder

    return write


GOOD = 'rule Good { strings: $a = "x" condition: $a }'


def test_bad_rules_are_rejected_individually(rules, tmp_path):
    folder = rules(
        {"good.yar": GOOD, "bad.yar": "rule {", "evil.yar": GOOD, "inc.yar": 'include "good.yar"'},
        tamper=["evil.yar"],
    )
    (folder / "unlisted.yar").write_text("rule Unlisted { condition: true }")
    compiled = compile_rules(folder, tmp_path / "state")
    assert compiled.rule_files == 1
    assert compiled.rejected.keys() == {"bad.yar", "evil.yar", "inc.yar"}
    assert "hash" in compiled.rejected["evil.yar"]


def test_rules_outside_the_directory_are_rejected(rules, tmp_path):
    folder = rules({"good.yar": GOOD})
    outside = tmp_path / "outside.yar"
    outside.write_text(GOOD)
    manifest = json.loads((folder / "manifest.json").read_text())
    digest = hashlib.sha256(GOOD.encode()).hexdigest()
    manifest["rulesets"][0]["files"]["../outside.yar"] = digest
    (folder / "manifest.json").write_text(json.dumps(manifest))
    assert "../outside.yar" in compile_rules(folder, tmp_path / "state").rejected


def test_rule_version_changes_with_content(rules, tmp_path):
    first = compile_rules(rules({"a.yar": GOOD}), tmp_path / "s").version
    assert compile_rules(rules({"a.yar": GOOD}), tmp_path / "s").version == first
    assert compile_rules(rules({"a.yar": GOOD + " "}), tmp_path / "s").version != first


def test_unusable_rules_raise(rules, tmp_path):
    with pytest.raises(RuleError):
        compile_rules(tmp_path / "missing", tmp_path / "state")
    with pytest.raises(RuleError):
        compile_rules(rules({"bad.yar": "rule {"}), tmp_path / "state")


def test_shipped_rules_all_compile_and_are_pinned(rule_state):
    compiled = compile_rules(PROJECT_ROOT / "rules", rule_state)
    assert compiled.rejected == {}
    assert compiled.rule_files > 300
    vendored = next(
        r for r in load_manifest(PROJECT_ROOT / "rules").rulesets if r.name == "reversinglabs"
    )
    assert len(vendored.revision) == 40
    assert vendored.license == "MIT"


async def test_changed_rules_are_reloaded_and_broken_ones_ignored(rules, tmp_path):
    from app.scanners.yara import YaraScanner

    folder = rules({"a.yar": GOOD})
    scanner = YaraScanner(Settings(rules_dir=folder, state_dir=tmp_path / "state"))
    await scanner.refresh()
    first = scanner.rules.version
    rules({"a.yar": GOOD, "b.yar": GOOD.replace("Good", "More")})
    await scanner.refresh()
    second = scanner.rules.version
    assert second != first
    (folder / "manifest.json").write_text("{}")
    await scanner.refresh()
    assert scanner.rules.version == second
    shutil.rmtree(folder)


# --- cache keys ---------------------------------------------------------------


def health(**changes):
    values = {"engine": "clamav", "available": True, "version": "1", "signature_version": "10"}
    return [EngineHealth(**{**values, **changes})]


def test_fingerprint_covers_everything_that_influences_results():
    base = fingerprint(Settings(), health())
    assert base == fingerprint(Settings(), health())
    variants = [
        fingerprint(Settings(), health(version="2")),
        fingerprint(Settings(), health(signature_version="11")),
        fingerprint(Settings(max_archive_depth=5), health()),
        fingerprint(Settings(max_archive_entries=5), health()),
        fingerprint(Settings(max_decompressed_size_mb=500), health()),
        fingerprint(Settings(max_compression_ratio=20), health()),
        fingerprint(Settings(required_engines="yara"), health()),
    ]
    assert len({base, *variants}) == len(variants) + 1
    assert fingerprint(Settings(), health(available=False)) is None
    assert cache_key("a", "exe", base) != cache_key("a", "pdf", base)


def test_transient_problems_are_not_cacheable():
    assert is_cacheable(OK)
    assert not is_cacheable([*OK, result("document", F.ERROR)])
    slow = EngineResult(engine="yara")
    slow.limit(LimitCode.TIME)
    assert not is_cacheable([slow])
    full = EngineResult(engine="archive")
    full.limit(LimitCode.DEPTH)
    assert is_cacheable([full])
    assert is_cacheable([*OK, result("reputation", F.ERROR)])


def test_every_requested_format_is_covered():
    requested = [
        "exe",
        "dll",
        "msi",
        "sys",
        "scr",
        "com",
        "bat",
        "cmd",
        "ps1",
        "so",
        "sh",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "docm",
        "xlsm",
        "rtf",
        "odt",
        "ods",
        "csv",
        "txt",
        "zip",
        "rar",
        "7z",
        "tar",
        "gz",
        "bz2",
        "xz",
        "py",
        "js",
        "ts",
        "php",
        "html",
        "css",
        "java",
        "jar",
        "c",
        "cpp",
        "cs",
        "json",
        "xml",
        "yaml",
        "apk",
        "aab",
        "ipa",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "svg",
        "webp",
        "bmp",
        "tiff",
        "mp3",
        "wav",
        "mp4",
        "mov",
        "avi",
        "mkv",
    ]
    known = {extension for fmt in FORMATS for extension in fmt.extensions}
    assert not set(requested) - known
