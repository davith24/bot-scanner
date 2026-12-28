"""File hashing."""

import asyncio
import hashlib
from pathlib import Path


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


async def sha256_file(path: Path) -> str:
    return await asyncio.to_thread(_sha256, path)
