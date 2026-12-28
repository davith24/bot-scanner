"""Health API, report rendering, process entry points and deployment files."""

import re
from datetime import timedelta

import httpx
import pytest
import yaml
from pydantic import SecretStr
from pypdf import PdfReader

from app import healthcheck
from app.api.server import create_app
from app.bot.report_pdf import render_pdf
from app.bot.report_text import MESSAGE_LIMIT, format_size, progress_text, report_text
from app.core.config import PROJECT_ROOT, get_settings
from app.database.models import EngineStatusRow, utcnow
from app.database.repositories import operations
from app.scanners.base import (
    EngineHealth,
    EngineResult,
    EngineStatus,
    FileIdentity,
    FindingKind,
    LimitCode,
)
from app.services.report_service import ReportData
from app.services.verdict_service import Coverage, Verdict


@pytest.fixture
async def api(settings, database):
    configured = settings.model_copy(update={"health_api_token": SecretStr("token")})
    transport = httpx.ASGITransport(app=create_app(configured, database))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def test_readiness_follows_worker_reports(api, database):
    assert (await api.get("/health/live")).status_code == 200
    assert (await api.get("/health/ready")).status_code == 503
    items = [EngineHealth(engine=name, available=True) for name in ("clamav", "yara", "worker")]
    async with database.session() as session:
        await operations.save_health(session, items)
    assert (await api.get("/health/ready")).json()["status"] == "ok"
    async with database.session() as session:
        row = await session.get(EngineStatusRow, "worker")
        row.checked_at = utcnow() - timedelta(minutes=10)
    response = await api.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["checks"] == {"database": True, "worker": False, "engines": True}


async def test_metrics_need_the_token(api, settings, database):
    assert (await api.get("/metrics")).status_code == 401
    assert (await api.get("/metrics", headers={"Authorization": "Bearer x"})).status_code == 401
    response = await api.get("/metrics", headers={"Authorization": "Bearer token"})
    assert response.json()["scans"]["queued"] == 0
    transport = httpx.ASGITransport(app=create_app(settings, database))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/metrics")).status_code == 404


async def test_database_outage_is_not_ready(api, database, monkeypatch):
    def broken():
        raise ConnectionError

    monkeypatch.setattr(database, "session", broken)
    assert (await api.get("/health/ready")).status_code == 503


def make_report(findings=3, text="x"):
    clamav = EngineResult(engine="clamav", version="1.5.5", duration_ms=1200)
    for index in range(findings):
        clamav.add(
            f"Win.Test.{index}-{text}", FindingKind.CONFIRMED, text * 200, object_path=text * 300
        )
    archive = EngineResult(engine="archive", status=EngineStatus.PARTIAL)
    for code in LimitCode:
        archive.limit(code, text * 150)
    failed = EngineResult(engine="document", status=EngineStatus.TIMEOUT, errors=["slow"])
    now = utcnow()
    return ReportData(
        scan_id="ABCDEFGH23456789",
        filename="ឯកសារ <script> 😀.exe",
        sha256="a" * 64,
        identity=FileIdentity(format_id="pe", label="Windows PE", mime="application/x", size=2048),
        verdict=Verdict.MALICIOUS,
        coverage=Coverage.PARTIAL,
        reasons=[],
        results=[clamav, archive, failed],
        signature_version="28219",
        signature_date=now,
        duration_ms=1500,
        scanned_at=now,
        created_at=now,
    )


@pytest.mark.parametrize("language", ["en", "km"])
@pytest.mark.parametrize("detailed", [True, False])
def test_reports_fit_into_a_message(language, detailed):
    text = report_text(make_report(200, "<&"), language, detailed=detailed)
    assert len(text) <= MESSAGE_LIMIT
    assert "&lt;script&gt;" in text
    assert "<script>" not in text
    for tag in ("b", "i", "code"):
        assert text.count(f"<{tag}>") == text.count(f"</{tag}>")
    assert "MALICIOUS" in text


@pytest.mark.parametrize("language", ["en", "km"])
def test_pdf_report(language, tmp_path):
    path = tmp_path / "report.pdf"
    path.write_bytes(render_pdf(make_report(80), language))
    reader = PdfReader(path)
    text = "".join(page.extract_text() for page in reader.pages)
    assert "ABCDEFGH23456789" in text
    assert "28219" in text


def test_pdf_lines_stay_readable_after_khmer_text(tmp_path):
    """Regression: a line ending in Khmer used to garble the line after it."""
    from app.bot.report_pdf import _Document

    openings = (
        "ខ្មែរ",
        "a ខ្មែរ",
        "ខ្មែរ a",
        "a → b",
        "中文",
        "😀",
        "ខ្មែរ word " * 40,
        "word ខ្មែរ " * 40,
    )
    pdf = _Document("test")
    for index, opening in enumerate(openings):
        pdf.line_of(opening, size=9)
        pdf.line_of(f"Matched signature number {index}", size=9)
        pdf.pair(opening[:20], opening[:20])
        pdf.pair(f"Label {index}", f"Value {index}")
        pdf.heading(opening[:20])
    path = tmp_path / "mixed.pdf"
    path.write_bytes(bytes(pdf.output()))
    text = "".join(page.extract_text() for page in PdfReader(path).pages)
    for index in range(len(openings)):
        assert f"Matched signature number {index}" in text
        assert f"Label {index}" in text
        assert f"Value {index}" in text
    assert text.count("word") >= 80


def test_formatting_helpers():
    assert [format_size(n) for n in (5, 2048, 3 * 1024**2)] == ["5 B", "2.0 KB", "3.0 MB"]
    assert "Unpacking" in progress_text("en", "a", "extracting")
    assert "Unpacking" not in progress_text("en", "a", "scanning")


def test_container_health_check(monkeypatch, tmp_path):
    import os

    monkeypatch.setenv("STATE_DIR", str(tmp_path))
    get_settings.cache_clear()
    assert healthcheck.main() == 1
    heartbeat = tmp_path / "heartbeat"
    heartbeat.touch()
    assert healthcheck.main() == 0
    os.utime(heartbeat, (1, 1))
    assert healthcheck.main() == 1
    get_settings.cache_clear()


def test_compose_file_keeps_its_security_properties():
    text = (PROJECT_ROOT / "docker-compose.yml").read_text()
    compose = yaml.safe_load(text)
    services = compose["services"]
    for name, service in services.items():
        assert service["read_only"], name
        assert service["cap_drop"] == ["ALL"], name
        assert service["mem_limit"], name
        assert "privileged" not in service, name
        assert "docker.sock" not in str(service), name
        for port in service.get("ports", []):
            assert port.startswith("127.0.0.1:"), name
    worker = services["worker"]
    assert "TELEGRAM_BOT_TOKEN" not in worker["environment"]
    assert all(compose["networks"][n].get("internal") for n in worker["networks"])
    assert "noexec" in compose["volumes"]["quarantine"]["driver_opts"]["o"]
    assert not re.search(r"PASSWORD:-[^}]", text)


async def test_main_requires_a_token(monkeypatch):
    import asyncio

    from app import main
    from app.core.config import Settings
    from app.core.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError):
        await main.run(Settings(), asyncio.Event())
