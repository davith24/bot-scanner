"""Reuse of earlier results for identical content."""

import hashlib
import json
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app import __version__
from app.core.config import Settings
from app.database.models import HashCache, ScanReport, utcnow
from app.scanners.base import EngineHealth, EngineResult
from app.services.report_service import ReportData, load_report


def fingerprint(settings: Settings, health: list[EngineHealth]) -> str | None:
    """Identify the exact scanner configuration, or None when it is incomplete.

    Any change to an engine, signature database, rule set or limit yields a new
    value, so results produced under other conditions are never reused.
    """
    if any(not item.available for item in health):
        return None
    state = {
        "app": __version__,
        "engines": sorted((h.engine, h.version, h.signature_version) for h in health),
        "limits": [
            settings.max_archive_depth,
            settings.max_archive_entries,
            settings.max_decompressed_size_mb,
            settings.max_compression_ratio,
            settings.scan_timeout_seconds,
            settings.yara_timeout_seconds,
            settings.analyzer_memory_mb,
        ],
        "required": sorted(settings.required_engines),
    }
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def cache_key(sha256: str, extension: str, scanner_fingerprint: str) -> str:
    """The extension is included because it influences type identification."""
    return hashlib.sha256(f"{sha256}\n{extension}\n{scanner_fingerprint}".encode()).hexdigest()


def is_cacheable(results: list[EngineResult]) -> bool:
    """Transient failures must be retried, not remembered."""
    return not any(
        result.status.is_failure
        or any(item.code == "time" for item in result.limitations)
        or result.errors
        for result in results
        if result.engine != "reputation"
    )


async def lookup(session: AsyncSession, key: str) -> ReportData | None:
    entry = await session.get(HashCache, key)
    if entry is None or entry.expires_at <= utcnow():
        return None
    return await load_report(session, ScanReport.id == entry.report_id)


async def store(
    session: AsyncSession, key: str, sha256: str, report_id: int, ttl_seconds: int
) -> None:
    if ttl_seconds <= 0:
        return
    await session.execute(delete(HashCache).where(HashCache.cache_key == key))
    session.add(
        HashCache(
            cache_key=key,
            sha256=sha256,
            report_id=report_id,
            expires_at=utcnow() + timedelta(seconds=ttl_seconds),
        )
    )
