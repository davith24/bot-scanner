# Verdict rules

The verdict follows fixed rules, implemented in `app/services/verdict_service.py`.
There is no score and no probability. The rules are checked in this order, and the
first match decides:

| # | Condition | Verdict | Reason code |
|---|---|---|---|
| 1 | An engine reports a **confirmed** finding | Malicious | `confirmed:<engine>` |
| 2 | An engine reports a **heuristic** finding | Suspicious | `heuristic:<engine>` |
| 3 | No required signature engine finished | Scan failed | `no_signature_engine` |
| 4 | The file itself is encrypted | Encrypted | `encrypted` |
| 5 | An engine that should have run failed or timed out | Partially scanned | `engine_failed:<engine>` |
| 6 | The format was not recognised, or the file is empty | Unsupported | `unidentified` |
| 7 | A limit, damage or missing support left something unchecked | Partially scanned | `limited:<engine>` |
| 8 | Everything applicable finished and found nothing | No threats detected | `no_findings` |

`engine_failed` and `limited` codes are added to every verdict they apply to. All
reason codes are stored with the report and included in the JSON export, so each
decision can be checked later.

## Kinds of finding

| Kind | Meaning | Examples |
|---|---|---|
| Confirmed | Matches a known malware signature | ClamAV signature, ReversingLabs YARA rule, hash listed in MalwareBazaar |
| Heuristic | A technique that is rarely legitimate | Auto-running macro that starts programs, PDF launch action, path traversal in an archive, ClamAV `Heuristics.*` alerts, 3 or more VirusTotal detections |
| Warning | Worth knowing, common in harmless files | Macros, extension mismatch, compressed program sections |

Warnings are shown but **never change the verdict**. Heuristic findings never lead to
*Malicious*, whatever their number.

## Coverage

| Coverage | Meaning |
|---|---|
| Complete | Every applicable engine finished, with no limitation |
| Partial | Something was not checked; the report lists what |
| None | No required signature engine finished |

`REQUIRED_ENGINES` (default `clamav,yara`) names the signature engines that must run.
If one of them fails, the best possible verdict without findings is *Partially
scanned*. If all fail, it is *Scan failed*.

Hash reputation is extra information. It can add a finding, but its failure does not
reduce coverage, and "hash not known" is never treated as a sign of safety.

## Reused results

A result is reused for identical content only when the application version, every
engine version, the virus definitions, the YARA rules and all scan limits are
unchanged, and it is not older than `CACHE_TTL`. Results with failures or timeouts
are never reused. A reused report is labelled and does not reveal who sent the file
before, or its earlier name.
