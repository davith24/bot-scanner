# Security review

Reviewed: version 1.0.0, December 2026, by the developer of the code. An independent
review is recommended before the bot is opened to the public.

## What is protected

The server and its credentials, the users' files and metadata, and the reliability of
the verdict. Uploaded files, file names, archive contents, Telegram updates and
callback data are all treated as hostile.

## Threats and controls

| Threat | Control | Verified by |
|---|---|---|
| Uploaded file is executed | No code path runs, imports or opens it with another program. Quarantine is mounted `noexec`, files have mode 0600 | End-to-end |
| Parser is exploited | Child process per parser: empty environment, no processes, no network, memory, CPU and time limits. The container runs as UID 1000, read-only, without capabilities, token or internet | Integration, end-to-end |
| Archive bomb | Limits on depth, entries, total size, ratio and time; exceeding one is reported | Integration, end-to-end |
| Path traversal, links | Members are stored under random names; links and special files are never created | Integration |
| Command injection through file names | No shell is used. Names are cleaned and serve for display only | Unit |
| Telegram HTML, PDF or JSON injection | Everything from a file is escaped | Unit, integration |
| Unauthorised use | Denied by default, checked before every handler; an internal error also denies | Integration |
| Reading other users' reports | Every query filters by the owner, including buttons with forged data | Integration |
| Overload | Rate limit, daily quota, limits on pending scans, queue and storage | Integration |
| Tampered YARA rules | SHA-256 manifest, no download at run time | Unit |
| Tampered virus definitions | freshclam checks ClamAV's signature; the volume is mounted only in the ClamAV and updater containers, never in the bot or worker | Relies on ClamAV, not tested here |
| Leaked credentials | Only in `.env`; removed from logs; not passed to children; the token is not given to the worker | Unit, end-to-end |
| Silent gaps in a scan | Failures and limits always lower the verdict; see [verdicts.md](verdicts.md) | Unit, integration, end-to-end |
| Vulnerable dependencies | Locked with hashes, wheels only, pip-audit in CI | CI commands run locally |

## Privacy

Stored: Telegram ID, settings, file name, size, type, SHA-256 and results, for
`REPORT_RETENTION_DAYS`. Not stored: file contents, names of users, chats. Files are never
sent to third parties. Hash lookup is off by default and needs the consent of each user.

## Findings during development

| Finding | Status |
|---|---|
| Office macros that could not be decoded were still allowed to count as fully checked | Fixed; now *Partially scanned* |
| Excel 4 macro sheets and document parts over 20 MB were not looked at, without saying so | Fixed; reported |
| The access check could be skipped when the database failed | Fixed; every error denies |
| The bot token appeared in logged request URLs | Fixed; redacted |
| A child process that flooded its output could block the worker | Fixed |
| A skipped required engine counted as passed | Fixed |

## Accepted risks

* **Python-level process and network blocks are a second line of defence.** Native code in
  an exploited parser can bypass an audit hook. The container limits still apply.
  For public bots, consider gVisor as the runtime of the worker.
* **The worker can reach PostgreSQL and Redis**, with the same database account as the bot. An
  attacker who controls the worker could read and change reports.
* **Traffic inside the Docker networks is not encrypted.** Do not spread the stack over
  several hosts without adding TLS.
* **CVE-2026-137940 in Pillow**, no fix available yet. It affects `ImageMath`, which nothing
  here uses. Pillow only comes with the PDF library and never opens uploads.
* **Reused results reveal that a file was scanned before**, but not by whom.
* **Telegram sees all files**, and bot chats are not end-to-end encrypted.

## Operating rules

* Keep `.env` at mode 600, and put real values only there, never in `.env.example`.
* If the token leaks, revoke it with @BotFather at once.
* Do not publish the ports of PostgreSQL, Redis or ClamAV.
* Update the images monthly.
