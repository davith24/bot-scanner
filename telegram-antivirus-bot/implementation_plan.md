# Implementation plan

The workspace was empty at the start, so nothing had to be preserved.

## Decisions

| Question | Decision | Reason |
|---|---|---|
| Bot framework | python-telegram-bot | Maintained, async, full Bot API |
| Queue | arq on Redis; in-process without Redis | Small and async; one code path for both profiles |
| Database | SQLAlchemy async, PostgreSQL; SQLite for development | Same models and migrations for both |
| ClamAV client | Own client, about 100 lines | The PyPI package `clamd` dates from 2014 and is synchronous |
| Archive library | libarchive | One maintained library for ZIP, RAR, 7z, TAR, ISO, CAB, DEB, RPM and more, without external programs |
| Parser isolation | One child process per parser | Limits memory and time per file and survives crashes |
| Token isolation | Bot and worker are separate; the worker has no token and no internet | A parser exploit gains little |
| YARA rules | ReversingLabs, pinned and vendored | MIT licence, malware families, few false positives |
| Verdict | Ordered rules without a score | Every result can be explained and checked |

## Changes from the specification

* **The result cache is checked in the worker**, not before queueing, because only the
  worker knows the current engine versions.
* **`pcodedmp` is excluded** (GPL-3.0), so VBA stomping is not detected.
* **`signature-base` and YARA Forge are not used**, because of their licences (DRL 1.1, and
  Elastic License in parts).
* **There is no quarantine archive.** Detected files are deleted after the scan like all others.

## Phases

| # | Phase | Result | Status |
|---|---|---|---|
| 1 | Research and plan | This file, [dependency_matrix.md](dependency_matrix.md) | Done |
| 2 | Foundation | Settings, logging, database, migrations | Done |
| 3 | File intake | Access, limits, quarantine, hashing | Done |
| 4 | Signature engines | ClamAV, YARA, manifest | Done |
| 5 | Static analysis | Type, documents, programs, archives, sandbox | Done |
| 6 | Verdict and reports | Rules, message, JSON, PDF | Done |
| 7 | Bot | Commands, buttons, English and Khmer | Done |
| 8 | Operation | Compose, worker, updater, health API | Done |
| 9 | Tests and CI | See [docs/test_results.md](docs/test_results.md) | CI not yet run on GitHub |
| 10 | Documentation | [README.md](README.md), [README_KM.md](README_KM.md), `docs/` | Done |

Open: a run against the real Telegram service, and the points in
[docs/limitations.md](docs/limitations.md).
