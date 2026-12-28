"""Authorization, rate limiting and sanitizing helpers."""

import secrets
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Callable
from enum import StrEnum

from app.core.config import Settings

_SCAN_ID_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"  # no look-alike characters
MAX_FILENAME_LENGTH = 200


class Access(StrEnum):
    """Per-user override stored in the database."""

    DEFAULT = "default"
    ALLOWED = "allowed"
    BLOCKED = "blocked"


def is_admin(settings: Settings, user_id: int) -> bool:
    return user_id in settings.admin_user_ids


def is_authorized(settings: Settings, user_id: int, access: Access) -> bool:
    """Fail closed: nobody has access unless configured or granted by an administrator."""
    if is_admin(settings, user_id):
        return True
    if access is Access.BLOCKED:
        return False
    return access is Access.ALLOWED or user_id in settings.allowed_user_ids


def new_scan_id() -> str:
    """Unguessable public identifier (about 78 bits)."""
    return "".join(secrets.choice(_SCAN_ID_ALPHABET) for _ in range(16))


def sanitize_filename(name: str | None, fallback: str = "file") -> str:
    """Return a display-only filename.

    The result is never used to build a filesystem path. Control characters and
    bidirectional overrides (used to disguise extensions) are removed.
    """
    if not name:
        return fallback
    cleaned = "".join(
        ch
        for ch in name.replace("\\", "/").rsplit("/", 1)[-1]
        # ZWJ, ZWNJ and ZWSP are legitimate in Khmer and other scripts.
        if ch in "\u200b\u200c\u200d" or unicodedata.category(ch)[0] != "C"
    ).strip()
    if len(cleaned) > MAX_FILENAME_LENGTH:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and len(ext) <= 10:
            cleaned = f"{stem[: MAX_FILENAME_LENGTH - len(ext) - 2]}….{ext}"
        else:
            cleaned = cleaned[: MAX_FILENAME_LENGTH - 1] + "…"
    return cleaned or fallback


def has_bidi_override(name: str) -> bool:
    return any(ch in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" for ch in name)


class RateLimiter:
    """Token bucket per user, held in memory by the single bot process."""

    def __init__(
        self,
        per_minute: int,
        clock: Callable[[], float] = time.monotonic,
        max_users: int = 10_000,
    ) -> None:
        self._capacity = float(per_minute)
        self._rate = per_minute / 60.0
        self._clock = clock
        self._max_users = max_users
        self._buckets: OrderedDict[int, tuple[float, float]] = OrderedDict()

    def allow(self, user_id: int) -> bool:
        now = self._clock()
        tokens, last = self._buckets.pop(user_id, (self._capacity, now))
        tokens = min(self._capacity, tokens + (now - last) * self._rate)
        allowed = tokens >= 1.0
        self._buckets[user_id] = (tokens - 1.0 if allowed else tokens, now)
        while len(self._buckets) > self._max_users:
            self._buckets.popitem(last=False)
        return allowed
