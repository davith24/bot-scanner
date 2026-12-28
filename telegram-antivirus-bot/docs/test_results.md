# Test results

Version 1.0.0, 28 December 2026.

## Summary

| Check | Result |
|---|---|
| Unit, integration and security tests, in the production image without network | **259 passed**, 0 failed |
| Line coverage | **94 %** (3,688 of 3,939 lines) |
| End-to-end test with real ClamAV 1.5, PostgreSQL 16 and Redis 7 | **21 passed**, 0 failed |
| First use with the real Telegram service | Bot connected, one 1.4 MB file scanned, report delivered, file deleted |
| Ruff, mypy (strict, 66 files) | No findings |
| pip-audit for Linux | 1 finding, not applicable: CVE-2026-137940 ([why](security.md#accepted-risks)) |
| Gitleaks over the Git history | No findings |
| actionlint for the CI workflow | No findings |

Repeat with `scripts/test.sh` and `scripts/e2e.sh`. The first also writes a browsable
coverage report to `coverage/html/index.html`.

## Tests

| Part | Tests | Content |
|---|---:|---|
| `unit` | 132 | Configuration, access rules, verdict rules, limits, sandbox, health API, PDF and JSON reports |
| `engines` | 55 | Every engine through the real sandbox: 16 harmless formats, EICAR, macros, Excel 4 macros, encryption, damage, path traversal |
| `bot` | 72 | Commands, buttons, forged button data, history, quota, cache, cancellation, signature update, process start and stop |

## End-to-end test

The complete production stack runs against a stand-in for the Telegram server.

| Scenario | Expected and observed |
|---|---|
| Text, PDF, DOCX, EXE | No threats detected |
| EICAR, directly and three archives deep | Malicious, found by the real ClamAV |
| Password-protected ZIP | Encrypted |
| ZIP with path traversal | Suspicious |
| Archive bomb (30 MB of zeros) | Partially scanned |
| Unknown format | Unsupported |
| Same file from a second user | Result reused, first file name not revealed |
| Unknown user, normal user on `/admin` | Refused |
| Four uploads at once | Each report belongs to its own file |
| `/update` | Real download of definitions, version reported |
| Worker restarted during operation | No job lost |
| ClamAV stopped | Never reported as clean |
| Worker container | UID 1000, no token, no internet, read-only, `noexec` quarantine, no capabilities |
| Logs | Contain no token |

## Not tested

* The CI workflow has not run on GitHub yet. Its commands were run locally.
* With the real Telegram service, only a single scan was observed. Buttons, PDF download and
  Khmer texts were only tested against the stand-in.
* Local Bot API server for files over 20 MB.
* MalwareBazaar and VirusTotal with a real key; tests use simulated responses.
* ARM64. Images and wheels exist for it, but all runs were on x86-64.
* Restoring a backup, long-term operation and high load.
* Real malware, by design. Detection quality is that of ClamAV and the ReversingLabs rules.

## Coverage notes

Coverage is measured by line, including the sandbox processes. Branches are not measured:
on Python 3.12 that slows the parsers down so much that scans time out. The least
covered file is the initial migration, whose downgrade was checked by hand.
