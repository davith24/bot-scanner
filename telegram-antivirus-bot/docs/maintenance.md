# Maintenance

| Task | How often |
|---|---|
| Virus definitions | Automatic, every four hours |
| Base images: `docker compose build --pull` and `docker compose up -d` | Monthly, and after security announcements |
| Dependencies | Weekly pull requests from Dependabot |
| YARA rules | Monthly, reviewed by hand |
| Test a restore of the backup | Quarterly |

## YARA rules

`rules/manifest.json` lists every rule file with its SHA-256. A file that is not listed
is ignored, and one that was changed is rejected and logged. Rules are never downloaded
at run time.

Update the ReversingLabs rules to a commit you have chosen:

```sh
uv run python -m scripts.update_yara_rules --commit <40-character commit>
git diff --stat rules/       # review before committing
scripts/test.sh engines
```

The script stops if the upstream licence is no longer MIT. It leaves out rules that do
not compile with the bundled YARA.

To add your own rule, put it in `rules/local/heuristics.yar` and run
`uv run python -m scripts.update_yara_rules --refresh`. Rules in this file can lead to
*Suspicious*, never to *Malicious*. To remove a vendored rule, delete the file and run the
same command.

## Dependencies

```sh
uv lock --upgrade && uv sync
scripts/test.sh
uv export --locked --no-dev --no-emit-project --format requirements-txt > /tmp/r.txt
uv run pip-audit -r /tmp/r.txt --require-hashes --disable-pip
```

Keep the `pcodedmp` override in `pyproject.toml`: that package is GPL-3.0 and not needed.
When Pillow publishes a fix for CVE-2026-137940, remove the exception from
`.github/workflows/ci.yml`. On Intel Macs pip-audit also reports `cryptography`
48.x; the containers use 51 or newer.

## Database changes

```sh
uv run alembic revision --autogenerate -m "describe the change"
uv run alembic upgrade head && uv run alembic check
```

Review the generated file; it has to work on both PostgreSQL and SQLite.

## Adding an engine

1. Implement the adapter interface in `app/scanners/base.py`. Derive from `SandboxedScanner` if it
   parses files in Python, and import its libraries before the sandbox closes.
2. Add it to `ScanningService` and to the format table in `app/scanners/coverage.py`.
3. Add its name to both translation files.
4. Run `uv run python -m scripts.generate_coverage_matrix`.

Every failure has to end in a status other than *completed*, and everything skipped in a
`limitation`. The verdict relies on both.

## Adding a language

Copy `app/bot/translations/en.py`, translate it and register it in
`translations/__init__.py`. Tests check that all keys and placeholders are present.

## Continuous integration

`.github/workflows/ci.yml` lies in the repository root, one level above this folder. It
runs lint, type checks, the test suite in the production image, the coverage report
(at least 85 %), a dependency audit, a search for credentials, and the end-to-end test.
