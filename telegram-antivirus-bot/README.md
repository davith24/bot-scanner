# Telegram Antivirus File Scanner

A Telegram bot that checks files with several independent, static malware
detection engines and explains the result. Files are never opened or run. They
are held in memory-backed storage and deleted as soon as the scan ends.

[ភាសាខ្មែរ](README_KM.md)

> No scanner detects all malware. A result without detections does not prove
> that a file is safe, and every report says so.

## What it does

| Engine | Purpose |
|---|---|
| ClamAV | Malware signatures, updated automatically |
| YARA | 308 malware-family rule files from ReversingLabs (MIT), plus local heuristics |
| File identification | Real type by content, extension mismatch, double extensions |
| Document analysis | Macros, auto-run actions, remote templates, embedded files in Office, OpenDocument, RTF, PDF, SVG |
| Program analysis | Metadata and anomalies in PE, ELF and Mach-O files |
| Archive analysis | Safe, limited unpacking, so that every other engine also sees the contents |
| Hash reputation | Optional: MalwareBazaar or VirusTotal, SHA-256 only, off by default |

There are seven verdicts: *No threats detected*, *Suspicious*, *Malicious*, *Partially
scanned*, *Scan failed*, *Unsupported* and *Encrypted*. A file is only reported as
*No threats detected* when every applicable engine finished without reaching a
limit. [docs/verdicts.md](docs/verdicts.md) lists the exact rules.

Reports are available in English and Khmer, as a message, JSON or PDF.

## Quick start

You need Docker with Compose v2.24 or newer, 6 GB of free memory, and a bot token from
[@BotFather](https://t.me/BotFather).

```sh
cp .env.example .env
openssl rand -hex 24    # run once for each of the two passwords below
```

Set these values in `.env`:

| Setting | Value |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Token from @BotFather |
| `ADMIN_USER_IDS` | Your numeric Telegram ID |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | The two generated passwords |

If you do not know your Telegram ID, leave `ADMIN_USER_IDS` empty for now. Start the
bot, send it `/start`, and it answers with your ID. Then fill it in and run the
command below again.

```sh
docker compose up -d --build --wait
```

Send the bot a file. To see a detection without real malware, use the harmless
[EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).

**Without passwords, for trying it out:** set `COMPOSE_PROFILES=dev`. This starts a
single bot container with SQLite next to ClamAV. It is not meant for production,
because the parsers then run in the container that holds the bot token.

## Commands

| Command | |
|---|---|
| `/scan` | Check a file, or reply with `/scan` to a file. Simply sending a file works too |
| `/status`, `/cancel` | Scans in progress |
| `/history`, `/report [ID]` | Earlier results, with JSON and PDF download |
| `/settings`, `/privacy` | Language, report style, hash lookup, deleting your data |
| `/start`, `/help` | Introduction and command list |
| `/admin`, `/health`, `/stats`, `/update` | Administrators only |

The bot works in private chats only and refuses everyone who is not listed in
`ADMIN_USER_IDS` or `ALLOWED_USER_IDS`, or was let in with `/admin allow ID`.

## Limits

Telegram's cloud API lets bots download files up to **20 MB**. Larger files need a
self-hosted Bot API server; see [docs/deployment.md](docs/deployment.md#files-over-20-mb).
Password-protected files cannot be inspected and are reported as such. See
[docs/limitations.md](docs/limitations.md) for the full list.

## Documentation

| | |
|---|---|
| [Deployment](docs/deployment.md) | Installation, configuration, upgrades, backup |
| [Administration](docs/administration.md) | Access, monitoring, signature updates |
| [Troubleshooting](docs/troubleshooting.md) | Symptoms and fixes |
| [Maintenance](docs/maintenance.md) | Updating rules and dependencies, migrations, tests |
| [Architecture](docs/architecture.md) | Components, scan sequence, database diagram |
| [Verdict rules](docs/verdicts.md) | How a result is decided |
| [Format coverage](docs/coverage_matrix.md) | What is checked for each file type |
| [Security review](docs/security.md) | Threats, controls, remaining risks |
| [Limitations and next steps](docs/limitations.md) | What it cannot do |
| [Test results](docs/test_results.md) | What was tested, and what was not |
| [Implementation plan](implementation_plan.md), [Dependencies](dependency_matrix.md) | Design decisions and licences |

## Development

```sh
uv sync                  # Python 3.12, all tools
scripts/test.sh          # full suite in the production image, without network
scripts/e2e.sh           # real ClamAV, PostgreSQL and Redis, fake Telegram server
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

No malware is needed or stored: tests build harmless samples in memory, and the
EICAR string is assembled at run time.
