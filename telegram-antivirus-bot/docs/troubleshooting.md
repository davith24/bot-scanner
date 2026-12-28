# Troubleshooting

Start with `docker compose ps` and `docker compose logs --tail 50 <service>`.

| Symptom | Cause and fix |
|---|---|
| `redis` keeps restarting, log says `REDIS_PASSWORD is not set` | Set it in `.env`, then `docker compose up -d` |
| `postgres` exits, log mentions a missing superuser password | Set `POSTGRES_PASSWORD` |
| `migrate` fails with `password authentication failed` | The password changed after the first start; see the note in [deployment.md](deployment.md#install) |
| Bot exits with `TELEGRAM_BOT_TOKEN is not set` | Set the token |
| Bot log shows `InvalidToken` or `Unauthorized` | The token is wrong or was revoked. Create a new one with @BotFather |
| Bot log shows `Conflict: terminated by other getUpdates request` | Another program uses the same token. Stop it; only one instance may poll |
| Bot answers "You do not have access" | Add the ID from that message to `ADMIN_USER_IDS`, or use `/admin allow` |
| Bot does not react in a group | Intended: reports are private, so it works in private chats only |
| `port is already allocated` when starting | Another program uses port 8080. Set `HEALTH_API_PORT` to a free port |
| `clamav` stays unhealthy for minutes | It is loading definitions. If it restarts, check for `OOMKilled` with `docker inspect` and raise `CLAMAV_MEMORY` |
| `/update` fails with exit code 17 | The mirror asked to wait. Try again in a few hours; the updater also retries by itself |
| Every scan is *Partially scanned* | Open the report: "Not checked" and "Unavailable or failed engines" name the reason. Usually ClamAV is down |
| Many scans end with a time limit | Raise `SCAN_TIMEOUT_SECONDS`, or lower `MAX_CONCURRENT_SCANS` |
| "The scanner is out of temporary storage" | Raise `QUARANTINE_SIZE`. Leftover files are removed hourly |
| "The scan took too long and was stopped" | The worker was restarted during the scan. Send the file again |
| Large files are refused although `MAX_FILE_SIZE_MB` is higher | Telegram's cloud limit is 20 MB; see [deployment.md](deployment.md#files-over-20-mb) |
| A harmless file is reported | See below |

## False positives

The report names the engine and the rule. For *Suspicious*, check whether the described
technique is expected, for example a macro you wrote yourself. For a ClamAV signature, report
it at <https://www.clamav.net/reports/fp>. A faulty YARA rule can be removed as described
in [maintenance.md](maintenance.md#yara-rules). There is no allowlist, on purpose: a hash
allowlist would let one mistaken entry hide malware.

## Running on macOS without Docker

Finder's Python is too old; use the uv environment. YARA, document, program and archive
analysis work directly. Without ClamAV, results are at best *Partially scanned*. macOS
does not enforce the memory limit of the sandbox, so use this for development only.
