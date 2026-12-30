"""Container health check: the process refreshed its heartbeat recently."""

import sys
import time

from app.core.config import get_settings

MAX_AGE_SECONDS = 180


def main() -> int:
    heartbeat = get_settings().state_dir / "heartbeat"
    try:
        return 0 if time.time() - heartbeat.stat().st_mtime < MAX_AGE_SECONDS else 1
    except FileNotFoundError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
