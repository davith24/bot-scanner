# Deployment

## Requirements

* Linux server (x86-64 or ARM64) with Docker Engine and Compose v2.24 or newer.
  Docker Desktop on macOS or Windows works for trials.
* 6 GB of memory for the containers. ClamAV alone keeps about 1 GB of definitions in
  memory and needs more while it reloads them.
* 10 GB of disk space.
* Outgoing HTTPS to `api.telegram.org` and `database.clamav.net`. No incoming port is
  needed, because the bot polls Telegram.

## Install

```sh
git clone <repository> && cd <repository>/telegram-antivirus-bot
cp .env.example .env && chmod 600 .env
```

Edit `.env`. These four values are required:

| Setting | |
|---|---|
| `TELEGRAM_BOT_TOKEN` | From @BotFather |
| `ADMIN_USER_IDS` | Numeric IDs, comma-separated |
| `POSTGRES_PASSWORD` | `openssl rand -hex 24` |
| `REDIS_PASSWORD` | `openssl rand -hex 24`, a different value |

Use letters and digits only in the two passwords, because they become part of
connection URLs. Then start the stack and wait until it is healthy:

```sh
docker compose up -d --build --wait
docker compose ps
```

The first start takes a few minutes while ClamAV loads. Send `/health` to the bot;
all six engines should show ✅.

> PostgreSQL stores its password when it first starts. Changing `POSTGRES_PASSWORD`
> later requires changing it in the database as well:
> `docker compose exec postgres psql -U scanner -c "ALTER USER scanner PASSWORD 'new'"`

## Profiles

| `COMPOSE_PROFILES` | Services | Use |
|---|---|---|
| `prod` | bot, worker, api, PostgreSQL, Redis, ClamAV, signature-updater, migrate | Production |
| `dev` | bot-dev, ClamAV, signature-updater | Trials and development |

The profiles use different databases. Data does not move from one to the other.

## Configuration

`.env.example` lists every setting with its default. The ones most often changed:

| Setting | Default | Notes |
|---|---|---|
| `ALLOWED_USER_IDS` | empty | More users can be added with `/admin allow ID` |
| `MAX_FILE_SIZE_MB` | 20 | More than 20 has no effect with Telegram's cloud API |
| `MAX_DECOMPRESSED_SIZE_MB` | 200 | Total size extracted from one archive |
| `MAX_ARCHIVE_DEPTH`, `MAX_ARCHIVE_ENTRIES` | 3, 1000 | Beyond this, results are *Partially scanned* |
| `SCAN_TIMEOUT_SECONDS` | 180 | Per file |
| `MAX_CONCURRENT_SCANS` | 2 | See sizing below |
| `DAILY_SCAN_QUOTA`, `MAX_PENDING_PER_USER` | 50, 3 | Per user |
| `REPORT_RETENTION_DAYS`, `AUDIT_RETENTION_DAYS` | 30, 90 | Older data is deleted hourly |
| `HEALTH_API_TOKEN` | empty | Enables `/metrics` |

Apply changes with `docker compose up -d`.

**Sizing.** Each parallel scan may use up to `ANALYZER_MEMORY_MB` in several child
processes. When you raise `MAX_CONCURRENT_SCANS`, raise `WORKER_MEMORY` with it.
`QUARANTINE_SIZE` is main memory: it must hold all queued files plus
`MAX_DECOMPRESSED_SIZE_MB` for each parallel scan.

## Optional hash lookup

```sh
OPTIONAL_REPUTATION_PROVIDER=malwarebazaar   # or virustotal
REPUTATION_API_KEY=...
```

Each user still has to enable it in `/settings`. Only the SHA-256 is sent. Check the
provider's terms first; the free VirusTotal API must not be used in commercial
products or services.

## Files over 20 MB

This needs your own [Bot API server](https://github.com/tdlib/telegram-bot-api),
which downloads without a size limit. **This setup was not tested in this project.**

1. Create an `api_id` and `api_hash` at <https://my.telegram.org>.
2. Build and run the server with `--local`, on a network the bot can reach.
3. Log the bot out of the cloud API once, by calling its `logOut` method.
4. In local mode the server hands over files as paths on disk. Mount its working
   directory into the `bot` container at the same path, read-only, and make it readable
   for user ID 1000. A `docker-compose.override.yml` is the right place for this.
5. Set `TELEGRAM_API_BASE_URL`, `TELEGRAM_LOCAL_MODE=true` and `MAX_FILE_SIZE_MB`, then raise
   `MAX_DECOMPRESSED_SIZE_MB`, `QUARANTINE_SIZE` and `SCAN_TIMEOUT_SECONDS`.
6. The server keeps its own copies of downloaded files. Delete them regularly, or
   uploads will be retained outside this project's control.

ClamAV does not scan files over 2 GB, so that is the upper limit.

## Upgrade

```sh
git pull
docker compose up -d --build --wait
```

Migrations run automatically before the bot and worker start. Back up first.

## Backup and restore

Only PostgreSQL holds data worth keeping. Definitions are downloaded again, and
quarantined files must not be backed up.

```sh
docker compose exec -T postgres pg_dump -U scanner -Fc scanner > backup.dump

docker compose stop bot worker api
docker compose exec -T postgres pg_restore -U scanner -d scanner --clean --if-exists < backup.dump
docker compose up -d --wait
```

A backup contains Telegram IDs, file names and hashes. Protect it, and delete it
according to your retention period.

## Uninstall

`docker compose down` stops the stack and keeps the data. Adding `--volumes` also
deletes all reports, users and definitions permanently.
