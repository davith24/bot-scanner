"""Telegram rendering of scan reports and progress. All values are HTML-escaped."""

from collections.abc import Callable
from html import escape

from app.bot.translations import t
from app.scanners.base import EngineStatus, FindingKind
from app.services.report_service import ReportData
from app.services.scanning_service import Stage
from app.services.verdict_service import Verdict

MESSAGE_LIMIT = 4096
VERDICT_ICONS = {
    Verdict.NO_THREATS: "🟢",
    Verdict.SUSPICIOUS: "🟠",
    Verdict.MALICIOUS: "🔴",
    Verdict.PARTIAL: "🟡",
    Verdict.FAILED: "⚫",
    Verdict.UNSUPPORTED: "⚪",
    Verdict.ENCRYPTED: "🔐",
}
_ENGINE_ICONS = {
    EngineStatus.COMPLETED: "✅",
    EngineStatus.PARTIAL: "🟡",
    EngineStatus.SKIPPED: "➖",
    EngineStatus.UNAVAILABLE: "❌",
    EngineStatus.TIMEOUT: "⏱",
    EngineStatus.ERROR: "❌",
}
_STAGE_KEYS = {
    Stage.QUEUED: "step_queued",
    Stage.IDENTIFYING: "step_identifying",
    Stage.EXTRACTING: "step_extracting",
    Stage.SCANNING: "step_scanning",
    Stage.REPORTING: "step_reporting",
}


def shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def format_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def verdict_title(language: str, verdict: Verdict) -> str:
    text = t(language, f"verdict_{verdict.value}")
    if language != "en":
        text += f" ({t('en', f'verdict_{verdict.value}')})"
    return text


def progress_text(language: str, filename: str, stage: str) -> str:
    """Show only steps that really happened plus the one in progress."""
    lines = [t(language, "progress_title", name=escape(shorten(filename, 80))), ""]
    lines.append(f"✅ {t(language, 'step_received')}")
    if stage == "received":
        return "\n".join(lines)
    lines.append(f"✅ {t(language, 'step_downloaded')}")
    if stage in ("downloaded", "done"):
        if stage == "done":
            lines.append(f"✅ {t(language, 'step_done')}")
        return "\n".join(lines)
    current = Stage(stage)
    for step in (Stage.IDENTIFYING, Stage.EXTRACTING, Stage.SCANNING, Stage.REPORTING):
        order = list(Stage)
        # Unpacking only happens for archives, so it is not claimed afterwards.
        if order.index(step) < order.index(current) and step is not Stage.EXTRACTING:
            lines.append(f"✅ {t(language, _STAGE_KEYS[step])}")
    lines.append(f"⏳ {t(language, _STAGE_KEYS[current])}")
    return "\n".join(lines)


def report_text(report: ReportData, language: str, *, detailed: bool) -> str:
    """Render a report that always fits into one Telegram message."""
    text = ""
    for limit in (10, 6, 3, 1):
        text = _render(report, language, detailed=detailed, limit=limit)
        if len(text) <= MESSAGE_LIMIT:
            return text
    return _render(report, language, detailed=False, limit=1)


def _render(report: ReportData, language: str, *, detailed: bool, limit: int) -> str:
    def tr(key: str) -> str:
        return t(language, key)

    lines = [
        f"{VERDICT_ICONS[report.verdict]} <b>{verdict_title(language, report.verdict)}</b>",
        "",
        f"<b>{tr('r_file')}:</b> {escape(shorten(report.filename, 120))}",
        f"<b>{tr('r_type')}:</b> {escape(report.identity.label)}",
    ]
    if detailed:
        lines += [
            f"<b>{tr('r_size')}:</b> {format_size(report.identity.size)}",
            f"<b>SHA-256:</b> <code>{report.sha256}</code>",
        ]
    lines.append(f"<b>{tr('r_id')}:</b> <code>{report.scan_id}</code>")
    _findings(lines, report, FindingKind.CONFIRMED, "r_threats", language, limit)
    _findings(lines, report, FindingKind.HEURISTIC, "r_suspicious", language, limit)
    if detailed:
        _findings(lines, report, FindingKind.WARNING, "r_warnings", language, limit)
        lines += ["", f"<b>{tr('r_engines')}</b>"]
        for result in report.results:
            seconds = f" · {result.duration_ms / 1000:.1f} s" if result.duration_ms else ""
            lines.append(
                f"{_ENGINE_ICONS[result.status]} {tr(f'engine_{result.engine}')}: "
                f"{tr(f'es_{result.status.value}')}{seconds}"
            )
            if result.engine == "reputation" and (note := result.metadata.get("lookup")):
                lines.append(f"    {escape(note)}")
    _coverage(lines, report, tr, limit)
    if detailed:
        date = f" ({report.signature_date:%Y-%m-%d})" if report.signature_date else ""
        lines += [
            "",
            f"<b>{tr('r_signatures')}:</b> "
            f"{escape(report.signature_version) or tr('r_unknown')}{date}",
            f"<b>{tr('r_time')}:</b> {report.scanned_at:%Y-%m-%d %H:%M} UTC",
            f"<b>{tr('r_duration')}:</b> {report.duration_ms / 1000:.1f} s",
        ]
        if report.from_cache:
            lines.append(f"♻️ {tr('r_reused')}")
    lines += [
        "",
        f"👉 <b>{tr('r_action')}:</b> {tr(f'action_{report.verdict.value}')}",
        "",
        f"<i>{tr('disclaimer')}</i>",
    ]
    return "\n".join(lines)


def _findings(
    lines: list[str],
    report: ReportData,
    kind: FindingKind,
    title: str,
    language: str,
    limit: int,
) -> None:
    items = report.findings(kind)
    if not items:
        return
    lines += ["", f"<b>{t(language, title)}</b>"]
    for engine, finding in items[:limit]:
        where = (
            f"\n    {t(language, 'r_inside')} {escape(shorten(finding.object_path, 100))}"
            if finding.object_path
            else ""
        )
        evidence = f"\n    {escape(shorten(finding.evidence, 160))}" if finding.evidence else ""
        lines.append(
            f"• <code>{escape(shorten(finding.name, 100))}</code> – "
            f"{t(language, f'engine_{engine}')}{where}{evidence}"
        )
    if len(items) > limit:
        lines.append(t(language, "r_more", count=len(items) - limit))


def _coverage(lines: list[str], report: ReportData, tr: Callable[[str], str], limit: int) -> None:
    lines += ["", f"<b>{tr('r_coverage')}:</b> {tr(f'cov_{report.coverage.value}')}"]
    if failed := report.failed_engines():
        names = ", ".join(
            f"{tr(f'engine_{r.engine}')} ({tr(f'es_{r.status.value}')})" for r in failed
        )
        lines.append(f"⚠️ <b>{tr('r_unavailable')}:</b> {names}")
    reasons = [item for result in report.results for item in result.limitations]
    seen: dict[str, str] = {}
    for item in reasons:
        seen.setdefault(item.code.value, item.detail)
    if seen:
        lines.append(f"<b>{tr('r_limits')}:</b>")
        for code, detail in list(seen.items())[: max(3, limit)]:
            suffix = f" – {escape(shorten(detail, 120))}" if detail else ""
            lines.append(f"• {tr(f'lim_{code}')}{suffix}")
