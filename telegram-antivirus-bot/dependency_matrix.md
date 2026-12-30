# Dependency matrix

Direct runtime dependencies as locked in `uv.lock`, December 2026. Python 3.12.

| Package | Version | Licence | Purpose |
|---|---|---|---|
| python-telegram-bot | 22.8 | LGPL-3.0 | Telegram Bot API |
| SQLAlchemy | 2.1.10 | MIT | Database access |
| Alembic | 1.20.1 | MIT | Migrations |
| asyncpg | 0.32.0 | Apache-2.0 | PostgreSQL driver |
| aiosqlite | 0.22.1 | MIT | SQLite driver, development |
| arq | 0.28.0 | MIT | Job queue |
| FastAPI | 0.169.1 | MIT | Health API |
| Uvicorn | 0.58.0 | BSD-3-Clause | HTTP server |
| httpx | 0.28.1 | BSD-3-Clause | Hash lookup |
| pydantic | 2.14.4 | MIT | Validation |
| pydantic-settings | 2.16.4 | MIT | Configuration |
| structlog | 26.1.0 | MIT or Apache-2.0 | Logging |
| psutil | 7.2.2 | BSD-3-Clause | Resource figures |
| yara-python | 4.5.4 | Apache-2.0 | YARA |
| python-magic | 0.4.27 | MIT | File identification |
| libarchive-c | 5.3 | CC0 | Archives |
| oletools | 0.60.2 | BSD | Office macros and objects |
| olefile | 0.47 | BSD | OLE containers |
| pypdf | 7.4.2 | BSD-3-Clause | PDF |
| pefile | 2024.8.26 | MIT | Windows programs |
| pyelftools | 0.33 | Public domain | Linux programs |
| macholib | 1.16.4 | MIT | macOS programs |
| defusedxml | 0.7.1 | PSF | Safe XML parsing |
| cryptography | 51.0.1 | Apache-2.0 or BSD-3-Clause | Needed by oletools |
| fpdf2 | 2.9.0 | LGPL-3.0 | PDF reports |
| uharfbuzz | 0.57.0 | Apache-2.0 | Khmer text shaping |

The two LGPL packages are used unmodified as separate libraries, which the licence allows
without affecting this project's own licence. Development tools are listed in
`pyproject.toml` and are not part of the production image.

## Services and data

| Component | Version | Licence |
|---|---|---|
| ClamAV, `clamav/clamav:1.5-debian-unprivileged` | 1.5 | GPL-2.0, separate process |
| PostgreSQL | 16 | PostgreSQL |
| Redis | 7 | RSALv2 or SSPLv1 from 7.4. Fine for internal use; Valkey is a drop-in alternative |
| Debian trixie: libarchive, libmagic | 3.7.4, 5.46 | BSD |
| ReversingLabs YARA rules | commit `e0a0be54` | MIT |
| Noto Sans, Noto Sans Khmer | | OFL-1.1 |

## Platform notes

* Only prebuilt wheels are installed, for Linux and macOS on x86-64 and ARM64.
* On Intel Macs `cryptography` stays at 48.x, because newer versions have no wheels there.
  The containers are not affected.
* arq requires redis-py below 6.

## Considered and rejected

| Package | Reason |
|---|---|
| `clamd` (PyPI) | Last release 2014, synchronous |
| `pcodedmp` | GPL-3.0 |
| `patool`, `rarfile`, `py7zr` | Start external programs, or cover one format each |
| `signature-base` rules | Detection Rule License 1.1 adds attribution duties for every match |
| YARA Forge packages | Contain rules under the Elastic License |
