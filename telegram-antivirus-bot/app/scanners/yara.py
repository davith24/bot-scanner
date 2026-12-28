"""Engine B: YARA with a pinned, hash-verified rule manifest."""

import asyncio
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ValidationError

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.logging import get_logger
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    EngineStatus,
    FindingKind,
    LimitCode,
    ScanObject,
    ScanRequest,
)
from app.scanners.isolation import SandboxedScanner, SandboxOptions

ENGINE_NAME = "yara"
MANIFEST_NAME = "manifest.json"
log = get_logger(__name__)


class RuleSet(BaseModel):
    """A group of rule files from one origin."""

    name: str
    source: str
    revision: str
    license: str
    # ``confirmed`` sets contain malware-family signatures; ``heuristic`` sets
    # describe suspicious techniques and can never yield a MALICIOUS verdict.
    trust: Literal["confirmed", "heuristic"]
    files: dict[str, str]  # path relative to the rules directory -> SHA-256


class RuleManifest(BaseModel):
    schema_version: Literal[1]
    rulesets: list[RuleSet]


class RuleError(AppError):
    """The rule collection cannot be used."""


@dataclass(slots=True)
class CompiledRules:
    version: str
    rule_files: int
    compiled_path: Path
    index_path: Path
    rejected: dict[str, str] = field(default_factory=dict)


def load_manifest(rules_dir: Path) -> RuleManifest:
    try:
        return RuleManifest.model_validate_json((rules_dir / MANIFEST_NAME).read_bytes())
    except (OSError, ValidationError) as exc:
        raise RuleError(f"rule manifest is missing or invalid: {type(exc).__name__}") from exc


def compile_rules(rules_dir: Path, state_dir: Path) -> CompiledRules:
    """Verify, validate and compile every rule file listed in the manifest.

    Files that are not listed are ignored. A file whose hash differs from the
    manifest, or that does not compile, is rejected without affecting the rest.
    """
    import yara

    manifest = load_manifest(rules_dir)
    root = rules_dir.resolve()
    sources: dict[str, str] = {}
    index: dict[str, dict[str, str]] = {}
    rejected: dict[str, str] = {}
    digest = hashlib.sha256(yara.__version__.encode())
    for ruleset in manifest.rulesets:
        for relative, expected in sorted(ruleset.files.items()):
            path = (root / relative).resolve()
            if not path.is_relative_to(root):
                rejected[relative] = "outside the rules directory"
                continue
            try:
                content = path.read_bytes()
            except OSError:
                rejected[relative] = "file is missing"
                continue
            actual = hashlib.sha256(content).hexdigest()
            if actual != expected:
                rejected[relative] = "hash does not match the manifest"
                continue
            try:
                source = content.decode("utf-8")
                yara.compile(source=source, includes=False)
            except (UnicodeDecodeError, yara.Error) as exc:
                rejected[relative] = f"does not compile: {exc}"[:200]
                continue
            namespace = f"r{len(sources)}"
            sources[namespace] = source
            index[namespace] = {"set": ruleset.name, "trust": ruleset.trust}
            digest.update(f"{relative}:{actual}:{ruleset.trust}".encode())
    if not sources:
        raise RuleError("no usable YARA rules")
    version = digest.hexdigest()[:12]
    state_dir.mkdir(parents=True, exist_ok=True)
    compiled_path = state_dir / f"rules-{version}.yac"
    index_path = state_dir / f"rules-{version}.json"
    temporary = state_dir / f".rules-{version}.{os.getpid()}"
    yara.compile(sources=sources, includes=False).save(str(temporary))
    temporary.replace(compiled_path)
    temporary.write_text(json.dumps(index))
    temporary.replace(index_path)
    for old in state_dir.glob("rules-*"):
        # Recent files may still be in use by a running scan.
        if version not in old.name and time.time() - old.stat().st_mtime > 3600:
            old.unlink(missing_ok=True)
    if rejected:
        log.warning("yara_rules_rejected", count=len(rejected), files=rejected)
    return CompiledRules(version, len(sources), compiled_path, index_path, rejected)


def match_objects(
    objects: list[ScanObject], options: SandboxOptions, deadline: float
) -> EngineResult:
    """Runs inside the sandbox."""
    import yara

    result = EngineResult(engine=ENGINE_NAME)
    if options.compiled_rules is None or options.rule_index is None:
        raise ValueError("compiled rules are required")
    rules = yara.load(str(options.compiled_rules))
    index: dict[str, dict[str, str]] = json.loads(options.rule_index.read_text())
    scanned = 0
    for obj in objects:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            result.limit(LimitCode.TIME, f"{len(objects) - scanned} item(s) not scanned in time")
            break
        try:
            matches = rules.match(
                str(obj.path), timeout=max(1, min(options.rule_timeout, int(remaining)))
            )
        except yara.TimeoutError:
            result.limit(LimitCode.TIME, f"{obj.display or 'file'}: rule matching timed out")
            continue
        except yara.Error as exc:
            result.errors.append(f"{obj.display or 'file'}: {exc}"[:200])
            result.limit(LimitCode.ENGINE_LIMIT, f"{obj.display or 'file'}: not scanned")
            continue
        scanned += 1
        for match in matches:
            _record(result, obj, match, index)
    result.metadata["objects_scanned"] = str(scanned)
    if objects and scanned == 0:
        result.status = EngineStatus.ERROR
    return result


def _record(
    result: EngineResult, obj: ScanObject, match: Any, index: dict[str, dict[str, str]]
) -> None:
    origin = index.get(match.namespace, {"set": "unknown", "trust": "heuristic"})
    meta = match.meta
    kind = FindingKind.CONFIRMED if origin["trust"] == "confirmed" else FindingKind.HEURISTIC
    identifiers = sorted({item.identifier for item in match.strings})
    evidence = str(meta.get("description", "")) or "Rule matched"
    evidence += f" [{origin['set']}]"
    if identifiers:
        evidence += f" patterns: {', '.join(identifiers[:5])}"
    result.add(
        str(match.rule),
        kind,
        evidence,
        category=str(meta.get("tc_detection_type") or meta.get("category") or "yara"),
        object_path=obj.display,
    )


class YaraScanner(SandboxedScanner):
    name = ENGINE_NAME
    task = "yara"

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.rules: CompiledRules | None = None
        self.load_error = "rules are not loaded"
        self._manifest_state: tuple[int, int] | None = None
        self._lock = asyncio.Lock()

    async def refresh(self) -> None:
        """Load the rules, or reload them after the manifest changed on disk."""
        async with self._lock:
            try:
                stat = (self._settings.rules_dir / MANIFEST_NAME).stat()
                state = (stat.st_mtime_ns, stat.st_size)
                if self.rules and state == self._manifest_state:
                    return
                rules = await asyncio.to_thread(
                    compile_rules, self._settings.rules_dir, self._settings.state_dir
                )
            except (RuleError, OSError) as exc:
                self.load_error = str(exc)
                if self.rules is None:
                    log.error("yara_rules_unavailable", error=self.load_error)
                else:
                    log.error("yara_reload_failed_keeping_previous", error=self.load_error)
                return
            self.rules, self._manifest_state = rules, state
            log.info("yara_rules_loaded", version=rules.version, files=rules.rule_files)

    def options(self) -> SandboxOptions:
        options = super().options()
        if self.rules:
            options.compiled_rules = self.rules.compiled_path
            options.rule_index = self.rules.index_path
        options.rule_timeout = self._settings.yara_timeout_seconds
        return options

    async def health(self) -> EngineHealth:
        await self.refresh()
        base = await super().health()
        if not base.available:
            return base
        if self.rules is None:
            return EngineHealth(
                engine=self.name, available=False, version=self.version, detail=self.load_error
            )
        rejected = len(self.rules.rejected)
        return EngineHealth(
            engine=self.name,
            available=True,
            version=self.version,
            signature_version=self.rules.version,
            detail=f"{self.rules.rule_files} rule files"
            + (f", {rejected} rejected" if rejected else ""),
        )

    async def scan(self, request: ScanRequest) -> EngineResult:
        await self.refresh()
        if self.rules is None:
            return EngineResult(
                engine=self.name, status=EngineStatus.UNAVAILABLE, errors=[self.load_error]
            )
        result = await super().scan(request)
        result.metadata["rules_version"] = self.rules.version
        return result
