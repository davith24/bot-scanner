# Administration

Administrators are listed in `ADMIN_USER_IDS`. They cannot be added or removed from
within Telegram, so a hijacked chat cannot appoint new ones.

## Access

| Action | Command |
|---|---|
| Let someone in | `/admin allow 123456789` |
| Lock someone out | `/admin block 123456789` |
| Go back to the configured default | `/admin reset 123456789` |

People find their ID by sending `/start`; the refusal message contains it. A block
overrides `ALLOWED_USER_IDS`. All changes and refused attempts are written to the
audit log.

## Monitoring

| Where | What |
|---|---|
| `/admin` | Queue, failures in 24 hours, engines, definition version |
| `/health` | Each engine with version, definitions and problems |
| `/stats` | Users, scans, verdicts, engine failures, durations, resources |
| `GET /health/live` | The API process is running |
| `GET /health/ready` | 200 if database, worker and required engines work, otherwise 503 |
| `GET /metrics` | The same figures as JSON; needs `Authorization: Bearer <HEALTH_API_TOKEN>` |

The API listens on `127.0.0.1:8080` only (`HEALTH_API_PORT` changes the port). Put a TLS reverse proxy in front of it if
other machines need it. Good alarm conditions:

* `/health/ready` returns 503 for more than five minutes.
* `signature_age_days` of the `clamav` engine is above 3.

## Virus definitions

The updater checks for new definitions every four hours (`UPDATE_INTERVAL_SECONDS`).
`/update` checks at once and reports the version before and after. If the download fails,
the existing definitions stay in use. The ClamAV mirror blocks clients that
download too often, so do not go below one hour.

Definitions older than `SIGNATURE_MAX_AGE_DAYS` are flagged in `/health` and in the log.

YARA rules are **not** updated automatically; see [maintenance.md](maintenance.md#yara-rules).

## Logs

```sh
docker compose logs -f bot worker
```

Logs are JSON and rotate at 5 × 10 MB per service. Bot tokens and passwords in URLs are
removed. File names and file contents are not logged; look scans up by `scan_id`.

## Audit log

```sh
docker compose exec postgres psql -U scanner -c \
  "SELECT created_at, actor_id, action, target, outcome FROM audit_logs ORDER BY id DESC LIMIT 20"
```

## Privacy requests

Users can delete their own finished scans under `/privacy`. To remove a user
completely, including settings and access status:

```sh
docker compose exec postgres psql -U scanner -c "DELETE FROM users WHERE id = 123456789"
```

Audit entries remain until `AUDIT_RETENTION_DAYS` has passed.
