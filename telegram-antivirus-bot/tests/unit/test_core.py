import json
import logging
import string

import pytest
from pydantic import ValidationError

from app.bot.application import COMMANDS
from app.bot.translations import LANGUAGES, t
from app.core.config import PROJECT_ROOT, Settings
from app.core.exceptions import ConfigurationError
from app.core.logging import configure_logging, get_logger, redact
from app.core.security import (
    Access,
    RateLimiter,
    has_bidi_override,
    is_authorized,
    new_scan_id,
    sanitize_filename,
)
from app.scanners.base import EngineStatus, LimitCode
from app.services.verdict_service import Coverage, Verdict

TOKEN = "123456789:AAabcdefghijklmnopqrstuvwxyz0123456789"


def test_id_lists_are_parsed(monkeypatch):
    monkeypatch.setenv("ADMIN_USER_IDS", "1, 2 3")
    monkeypatch.setenv("ALLOWED_USER_IDS", "")
    settings = Settings()
    assert settings.admin_user_ids == {1, 2, 3}
    assert settings.allowed_user_ids == frozenset()


@pytest.mark.parametrize(
    "values",
    [
        {"admin_user_ids": "abc"},
        {"database_url": "mysql://x"},
        {"optional_reputation_provider": "virustotal"},
        {"max_file_size_mb": 0},
        {"max_file_size_mb": 100, "max_decompressed_size_mb": 50},
        {"required_engines": "nonsense"},
        {"required_engines": " "},
    ],
)
def test_invalid_configuration_is_rejected(values):
    with pytest.raises(ValidationError):
        Settings(**values)


def test_upload_limit_depends_on_bot_api_mode():
    assert Settings(max_file_size_mb=100).effective_max_file_size == 20 * 1024 * 1024
    local = Settings(max_file_size_mb=100, telegram_local_mode=True)
    assert local.effective_max_file_size == 100 * 1024 * 1024


def test_token_is_required_and_hidden():
    with pytest.raises(ConfigurationError):
        Settings().require_bot_token()
    settings = Settings(telegram_bot_token=TOKEN)
    assert settings.require_bot_token() == TOKEN
    assert TOKEN not in repr(settings)


def test_env_example_lists_every_setting():
    lines = (PROJECT_ROOT / ".env.example").read_text().splitlines()
    keys = {line.lstrip("# ").split("=")[0] for line in lines if "=" in line}
    internal = {  # fixed by the container images
        "QUARANTINE_DIR", "STATE_DIR", "RULES_DIR", "SIGNATURE_CONTROL_DIR",
        "HEALTH_API_HOST", "CLAMAV_CONNECT_TIMEOUT_SECONDS", "REPUTATION_TIMEOUT_SECONDS",
    }  # fmt: skip
    missing = {name.upper() for name in Settings.model_fields} - keys - internal
    assert not missing


def test_authorization_fails_closed():
    settings = Settings(admin_user_ids="1", allowed_user_ids="2,3")
    assert is_authorized(settings, 1, Access.BLOCKED)
    assert is_authorized(settings, 2, Access.DEFAULT)
    assert not is_authorized(settings, 3, Access.BLOCKED)
    assert is_authorized(settings, 4, Access.ALLOWED)
    assert not is_authorized(settings, 5, Access.DEFAULT)
    assert not is_authorized(Settings(), 5, Access.DEFAULT)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, "file"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\x\\a.doc", "a.doc"),
        ("a\x00b\nc.txt", "abc.txt"),
        ("invoice\u202efdp.exe", "invoicefdp.exe"),
        ("ឯកសារ\u200bខ្មែរ.pdf", "ឯកសារ\u200bខ្មែរ.pdf"),
        ("/", "file"),
    ],
)
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_long_names_keep_their_extension():
    name = sanitize_filename("a" * 500 + ".docx")
    assert len(name) <= 200
    assert name.endswith("….docx")
    assert len(sanitize_filename("b" * 500)) == 200
    assert has_bidi_override("a\u202eb")


def test_scan_ids_are_unique():
    assert len({new_scan_id() for _ in range(1000)}) == 1000


def test_rate_limiter_refills_and_is_bounded():
    now = 0.0
    limiter = RateLimiter(per_minute=2, clock=lambda: now, max_users=2)
    assert [limiter.allow(1) for _ in range(3)] == [True, True, False]
    now = 31.0
    assert limiter.allow(1)
    assert not limiter.allow(1)
    for user in range(5):
        limiter.allow(user)
    assert len(limiter._buckets) == 2


def test_secrets_are_redacted_from_logs(capsys):
    url = "postgresql+asyncpg://user:hunter2@db/x"
    assert "hunter2" not in redact(url)
    root = logging.getLogger()
    previous = root.handlers[:], root.level
    try:
        configure_logging("INFO", "json")
        get_logger("test").info("request", url=f"https://api.telegram.org/bot{TOKEN}/getMe")
        logging.getLogger("other").warning("token %s", TOKEN)
        lines = capsys.readouterr().err.splitlines()
    finally:
        root.handlers[:], root.level = previous
    assert len(lines) == 2
    assert all(TOKEN not in line for line in lines)
    assert json.loads(lines[0])["event"] == "request"


def fields(text):
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


def test_translations_are_complete():
    english, khmer = LANGUAGES["en"], LANGUAGES["km"]
    assert english.keys() == khmer.keys()
    for key, text in english.items():
        assert fields(text) == fields(khmer[key]), key
        for tag in ("<b>", "</b>", "<code>", "</code>", "<i>", "</i>"):
            assert text.count(tag) == khmer[key].count(tag), (key, tag)
    assert COMMANDS["en"].keys() == COMMANDS["km"].keys()


def test_every_code_has_a_translation():
    keys = [f"verdict_{v}" for v in Verdict] + [f"action_{v}" for v in Verdict]
    keys += [f"cov_{c}" for c in Coverage] + [f"es_{s}" for s in EngineStatus]
    keys += [f"lim_{c}" for c in LimitCode]
    assert not [key for key in keys if key not in LANGUAGES["en"]]
    assert t("km", "missing-key") == "missing-key"
    assert t("xx", "on") == "on"
