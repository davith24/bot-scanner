import asyncio
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from app.core.config import PROJECT_ROOT, Settings
from app.database.session import Database
from app.services.file_service import Quarantine
from app.services.scanning_service import ScanningService, ScanOutcome
from app.workers.scan_worker import ScanProcessor
from tests.fixtures.clamd import FakeClamd

USER, OTHER_USER, ADMIN, STRANGER = 1001, 1002, 9001, 6666


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """A developer's .env or shell must not influence tests."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setitem(Settings.model_config, "env_file", None)


@pytest.fixture
async def clamd() -> AsyncIterator[FakeClamd]:
    server = FakeClamd()
    await server.start()
    yield server
    await server.stop()


@pytest.fixture(scope="session")
def rule_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Compiled YARA rules, shared because compiling is the slow part."""
    return tmp_path_factory.mktemp("state")


@pytest.fixture
def settings(tmp_path: Path, clamd: FakeClamd, rule_state: Path) -> Settings:
    return Settings(
        telegram_bot_token="123456789:TEST-token-for-automated-tests-only",  # type: ignore[arg-type]
        admin_user_ids=frozenset({ADMIN}),
        allowed_user_ids=frozenset({USER, OTHER_USER}),
        database_url=os.environ.get(  # type: ignore[arg-type]
            "TEST_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
        ),
        quarantine_dir=tmp_path / "quarantine",
        state_dir=rule_state,
        clamav_port=clamd.port,
        scan_timeout_seconds=60,
    )


@pytest.fixture
async def database(settings: Settings) -> AsyncIterator[Database]:
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", settings.database_url.get_secret_value())
    await asyncio.to_thread(command.upgrade, config, "head")
    db = Database(settings.database_url.get_secret_value())
    yield db
    await db.close()


@pytest.fixture
def quarantine(settings: Settings) -> Quarantine:
    storage = Quarantine(settings.quarantine_dir)
    storage.prepare()
    return storage


@pytest.fixture
def scanning(settings: Settings, quarantine: Quarantine) -> ScanningService:
    return ScanningService(settings, quarantine)


@pytest.fixture
def processor(
    settings: Settings, database: Database, quarantine: Quarantine, scanning: ScanningService
) -> ScanProcessor:
    return ScanProcessor(settings, database, quarantine, scanning)


@pytest.fixture
def scan(
    scanning: ScanningService, tmp_path: Path
) -> Callable[[str, bytes], Awaitable[ScanOutcome]]:
    """Scan bytes through the complete engine pipeline."""

    async def run(name: str, content: bytes) -> ScanOutcome:
        path = tmp_path / "sample"
        path.write_bytes(content)
        return await scanning.scan(path, name)

    return run
