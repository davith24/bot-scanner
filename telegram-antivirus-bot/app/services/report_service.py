"""Report model, persistence mapping and JSON export."""

from datetime import datetime, timedelta

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database.models import (
    Detection,
    ScanJob,
    ScannerResult,
    ScanReport,
    utcnow,
)
from app.scanners.base import (
    EngineResult,
    EngineStatus,
    FileIdentity,
    Finding,
    FindingKind,
    Limitation,
)
from app.services.verdict_service import Coverage, Decision, Verdict

DISCLAIMER = (
    "No scanner detects all malware. A result without detections does not guarantee "
    "that the file is safe."
)


class ReportData(BaseModel):
    scan_id: str
    filename: str
    sha256: str
    identity: FileIdentity
    verdict: Verdict
    coverage: Coverage
    reasons: list[str]
    results: list[EngineResult]
    signature_version: str = ""
    signature_date: datetime | None = None
    duration_ms: int
    scanned_at: datetime
    created_at: datetime
    from_cache: bool = False

    def findings(self, kind: FindingKind) -> list[tuple[str, Finding]]:
        return [(r.engine, f) for r in self.results for f in r.findings if f.kind is kind]

    def failed_engines(self) -> list[EngineResult]:
        return [r for r in self.results if r.status.is_failure]


def build_report(
    *,
    job: ScanJob,
    identity: FileIdentity,
    results: list[EngineResult],
    decision: Decision,
    duration_ms: int,
    scanned_at: datetime | None = None,
    from_cache: bool = False,
) -> ReportData:
    clamav = next((r for r in results if r.engine == "clamav"), None)
    date_text = clamav.metadata.get("signature_date") if clamav else None
    now = utcnow()
    return ReportData(
        scan_id=job.scan_id,
        filename=job.filename,
        sha256=job.sha256,
        identity=identity,
        verdict=decision.verdict,
        coverage=decision.coverage,
        reasons=decision.reasons,
        results=results,
        signature_version=clamav.metadata.get("signature_version", "") if clamav else "",
        signature_date=datetime.fromisoformat(date_text) if date_text else None,
        duration_ms=duration_ms,
        scanned_at=scanned_at or now,
        created_at=now,
        from_cache=from_cache,
    )


def to_rows(report: ReportData, job: ScanJob, retention_days: int) -> ScanReport:
    return ScanReport(
        job_id=job.id,
        user_id=job.user_id,
        verdict=report.verdict.value,
        reasons=report.reasons,
        coverage=report.coverage.value,
        identity=report.identity.model_dump(mode="json"),
        signature_version=report.signature_version,
        signature_date=report.signature_date,
        duration_ms=report.duration_ms,
        from_cache=report.from_cache,
        scanned_at=report.scanned_at,
        created_at=report.created_at,
        expires_at=report.created_at + timedelta(days=retention_days),
        results=[
            ScannerResult(
                engine=result.engine,
                version=result.version[:128],
                status=result.status.value,
                limitations=[item.model_dump(mode="json") for item in result.limitations],
                errors=result.errors,
                details=result.metadata,
                encrypted=result.encrypted,
                duration_ms=result.duration_ms,
                detections=[
                    Detection(
                        name=finding.name,
                        kind=finding.kind.value,
                        category=finding.category,
                        evidence=finding.evidence,
                        object_path=finding.object_path,
                    )
                    for finding in result.findings
                ],
            )
            for result in report.results
        ],
    )


def from_rows(row: ScanReport) -> ReportData:
    return ReportData(
        scan_id=row.job.scan_id,
        filename=row.job.filename,
        sha256=row.job.sha256,
        identity=FileIdentity.model_validate(row.identity),
        verdict=Verdict(row.verdict),
        coverage=Coverage(row.coverage),
        reasons=row.reasons,
        results=[
            EngineResult(
                engine=item.engine,
                version=item.version,
                status=EngineStatus(item.status),
                limitations=[Limitation.model_validate(value) for value in item.limitations],
                errors=item.errors,
                metadata=item.details,
                encrypted=item.encrypted,
                duration_ms=item.duration_ms,
                findings=[
                    Finding(
                        name=detection.name,
                        kind=FindingKind(detection.kind),
                        category=detection.category,
                        evidence=detection.evidence,
                        object_path=detection.object_path,
                    )
                    for detection in item.detections
                ],
            )
            for item in row.results
        ],
        signature_version=row.signature_version,
        signature_date=row.signature_date,
        duration_ms=row.duration_ms,
        scanned_at=row.scanned_at,
        created_at=row.created_at,
        from_cache=row.from_cache,
    )


async def load_report(session: AsyncSession, *conditions: object) -> ReportData | None:
    query = (
        select(ScanReport)
        .join(ScanReport.job)
        .where(*conditions)  # type: ignore[arg-type]
        .order_by(ScanReport.id.desc())
        .limit(1)
        .options(
            selectinload(ScanReport.job),
            selectinload(ScanReport.results).selectinload(ScannerResult.detections),
        )
    )
    row = (await session.execute(query)).scalar_one_or_none()
    return from_rows(row) if row else None


def to_json(report: ReportData) -> bytes:
    body = report.model_dump(mode="json")
    body["disclaimer"] = DISCLAIMER
    import json

    return json.dumps(body, ensure_ascii=False, indent=2).encode()
