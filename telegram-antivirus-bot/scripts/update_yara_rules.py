"""Vendor a pinned revision of the ReversingLabs YARA rules.

Rules are never updated automatically. An operator picks an upstream commit,
runs this script, reviews the resulting diff and commits it:

    python -m scripts.update_yara_rules --commit <40-character sha>
    python -m scripts.update_yara_rules --refresh   # only re-hash local rules
"""

import argparse
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

import yara

from app.core.config import PROJECT_ROOT
from app.scanners.yara import MANIFEST_NAME, RuleManifest, RuleSet

RULES = PROJECT_ROOT / "rules"
VENDOR = RULES / "vendor" / "reversinglabs"
ARCHIVE_URL = "https://codeload.github.com/reversinglabs/reversinglabs-yara-rules/tar.gz/{commit}"
MAX_DOWNLOAD = 50 * 1024 * 1024


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hashes(folder: Path) -> dict[str, str]:
    return {
        path.relative_to(RULES).as_posix(): sha256(path)
        for path in sorted(folder.rglob("*"))
        if path.suffix in (".yar", ".yara")
    }


def vendor(commit: str) -> None:
    with urllib.request.urlopen(ARCHIVE_URL.format(commit=commit), timeout=60) as response:
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        sys.exit("download is larger than expected")
    accepted: dict[str, bytes] = {}
    license_text = b""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            parts = Path(member.name).parts[1:]
            source = archive.extractfile(member) if member.isfile() else None
            if source is None or ".." in parts:
                continue
            if parts == ("LICENSE",):
                license_text = source.read()
            elif parts and parts[0] == "yara" and parts[-1].endswith(".yara"):
                accepted["/".join(parts[1:])] = source.read()
    if b"Permission is hereby granted, free of charge" not in license_text:
        sys.exit("upstream licence is no longer MIT; review before updating")
    shutil.rmtree(VENDOR, ignore_errors=True)
    VENDOR.mkdir(parents=True)
    (VENDOR / "LICENSE").write_bytes(license_text)
    for name, content in sorted(accepted.items()):
        try:
            yara.compile(source=content.decode("utf-8"), includes=False)
        except (yara.Error, UnicodeDecodeError) as exc:
            print(f"skipped {name}: {exc}")
            continue
        target = VENDOR / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def write_manifest(commit: str) -> None:
    manifest = RuleManifest(
        schema_version=1,
        rulesets=[
            RuleSet(
                name="reversinglabs",
                source="https://github.com/reversinglabs/reversinglabs-yara-rules",
                revision=commit,
                license="MIT",
                trust="confirmed",
                files=hashes(VENDOR),
            ),
            RuleSet(
                name="local-test",
                source="this repository",
                revision="1",
                license="same as project",
                trust="confirmed",
                files={"local/test_files.yar": sha256(RULES / "local" / "test_files.yar")},
            ),
            RuleSet(
                name="local-heuristics",
                source="this repository",
                revision="1",
                license="same as project",
                trust="heuristic",
                files={"local/heuristics.yar": sha256(RULES / "local" / "heuristics.yar")},
            ),
        ],
    )
    text = json.dumps(manifest.model_dump(), indent=2, sort_keys=True) + "\n"
    (RULES / MANIFEST_NAME).write_text(text)
    print({ruleset.name: len(ruleset.files) for ruleset in manifest.rulesets})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--commit", help="full upstream commit hash")
    group.add_argument("--refresh", action="store_true", help="re-hash the rules on disk")
    args = parser.parse_args()
    if args.refresh:
        current = RuleManifest.model_validate_json((RULES / MANIFEST_NAME).read_bytes())
        commit = next(r.revision for r in current.rulesets if r.name == "reversinglabs")
    else:
        if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
            sys.exit("a full 40-character commit hash is required")
        commit = args.commit
        vendor(commit)
    write_manifest(commit)


if __name__ == "__main__":
    main()
