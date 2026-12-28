"""Quarantine storage for untrusted files.

Files live under random names in a private directory that the containers mount
with ``noexec``. They are deleted as soon as a scan ends.
"""

import re
import secrets
import shutil
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from app.core.logging import get_logger

log = get_logger(__name__)
_NAME = re.compile(r"[0-9a-f]{32}")
_WORK_PREFIX = "work-"


class Quarantine:
    def __init__(self, root: Path) -> None:
        self._root = root

    def prepare(self) -> None:
        self._root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def reserve(self) -> tuple[str, Path]:
        """Create an empty private file and return its random name and path."""
        name = secrets.token_hex(16)
        path = self._root / name
        path.touch(mode=0o600, exist_ok=False)
        return name, path

    def path_for(self, name: str) -> Path:
        # Names come from the database; validating them keeps a corrupted or
        # tampered row from pointing anywhere else.
        if not _NAME.fullmatch(name):
            raise ValueError("invalid storage name")
        return self._root / name

    def delete(self, name: str | None) -> None:
        if name:
            self.path_for(name).unlink(missing_ok=True)

    def free_bytes(self) -> int:
        return shutil.disk_usage(self._root).free

    @contextmanager
    def work_dir(self) -> Iterator[Path]:
        """Private directory for extracted content, always removed afterwards."""
        path = Path(tempfile.mkdtemp(prefix=_WORK_PREFIX, dir=self._root))
        try:
            yield path
        finally:
            shutil.rmtree(path, ignore_errors=True)
            if path.exists():
                log.error("work_dir_not_removed", path=path.name)

    def remove_orphans(self, in_use: set[str], older_than_seconds: float) -> int:
        """Delete leftovers of crashed processes. Only touches names we generate."""
        if not self._root.is_dir():
            return 0
        removed = 0
        cutoff = time.time() - older_than_seconds
        for path in self._root.iterdir():
            is_work = path.name.startswith(_WORK_PREFIX) and path.is_dir()
            is_file = bool(_NAME.fullmatch(path.name)) and path.name not in in_use
            try:
                if not (is_work or is_file) or path.lstat().st_mtime > cutoff:
                    continue
                if is_work:
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink(missing_ok=True)
                removed += 1
            except FileNotFoundError:
                continue
        return removed
