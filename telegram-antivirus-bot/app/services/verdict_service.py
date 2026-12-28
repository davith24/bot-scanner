"""Deterministic, documented aggregation of engine results.

Rules are evaluated in order and the first match decides. ``docs/verdicts.md``
describes them for administrators. No score or probability is calculated.
"""

from enum import StrEnum

from pydantic import BaseModel, Field

from app.scanners.base import EngineResult, EngineStatus, FileIdentity, FindingKind


class Verdict(StrEnum):
    NO_THREATS = "no_threats"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"
    ENCRYPTED = "encrypted"


class Coverage(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    NONE = "none"


class Decision(BaseModel):
    verdict: Verdict
    coverage: Coverage
    # Machine-readable audit trail, e.g. ``confirmed:clamav``.
    reasons: list[str] = Field(default_factory=list)


# Informational engines never affect coverage.
OPTIONAL_ENGINES = frozenset({"reputation"})


def decide(
    identity: FileIdentity, results: list[EngineResult], required: frozenset[str]
) -> Decision:
    by_name = {result.engine: result for result in results}
    failed = sorted(
        {r.engine for r in results if r.status.is_failure and r.engine not in OPTIONAL_ENGINES}
        # Required engines apply to every file, so "skipped" is a failure too.
        | {
            name
            for name in required
            if name not in by_name or by_name[name].status is EngineStatus.SKIPPED
        }
    )
    required_ok = [
        name
        for name in required
        if name in by_name
        and by_name[name].status in (EngineStatus.COMPLETED, EngineStatus.PARTIAL)
    ]
    limited = sorted(
        r.engine
        for r in results
        if r.status is EngineStatus.PARTIAL and r.engine not in OPTIONAL_ENGINES
    )
    unidentified = identity.format_id in ("unknown", "empty")
    encrypted = any(r.encrypted for r in results)

    notes = [f"engine_failed:{name}" for name in failed] + [f"limited:{name}" for name in limited]
    if not required_ok:
        coverage = Coverage.NONE
    elif failed or limited or encrypted or unidentified:
        coverage = Coverage.PARTIAL
    else:
        coverage = Coverage.COMPLETE

    def reach(verdict: Verdict, *reasons: str) -> Decision:
        return Decision(verdict=verdict, coverage=coverage, reasons=[*reasons, *notes])

    def engines_with(kind: FindingKind) -> list[str]:
        return sorted({r.engine for r in results if any(f.kind is kind for f in r.findings)})

    # 1. A malware signature decides, even when other engines failed.
    if confirmed := engines_with(FindingKind.CONFIRMED):
        return reach(Verdict.MALICIOUS, *(f"confirmed:{name}" for name in confirmed))
    # 2. Heuristic findings.
    if heuristic := engines_with(FindingKind.HEURISTIC):
        return reach(Verdict.SUSPICIOUS, *(f"heuristic:{name}" for name in heuristic))
    # 3. No signature engine produced a result.
    if not required_ok:
        return reach(Verdict.FAILED, "no_signature_engine")
    # 4. The content could not be read because of encryption.
    if encrypted:
        return reach(Verdict.ENCRYPTED, "encrypted")
    # 5. An engine that should have run did not finish.
    if failed:
        return reach(Verdict.PARTIAL)
    # 6. Unknown format: only generic checks were possible.
    if unidentified:
        return reach(Verdict.UNSUPPORTED, "unidentified")
    # 7. Something was skipped because of a limit, damage or missing support.
    if limited:
        return reach(Verdict.PARTIAL)
    # 8. Every applicable engine finished and found nothing.
    return reach(Verdict.NO_THREATS, "no_findings")
