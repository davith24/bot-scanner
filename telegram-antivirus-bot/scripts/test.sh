#!/bin/sh
# Runs the test suite in the test image: same libraries as production, no
# network. Parts run at the same time unless one is named:
#   scripts/test.sh [unit|engines|bot]   run tests (all parts by default)
#   scripts/test.sh report               only combine and print the coverage
set -eu
cd "$(dirname "$0")/.."
image=telegram-antivirus-bot:test
out="$PWD/coverage"

part() {
    case "$1" in
        unit) paths="tests/unit tests/security tests/integration/test_api_and_reports.py" ;;
        engines) paths="tests/integration/test_engines.py" ;;
        bot) paths="tests/integration/test_bot.py tests/integration/test_pipeline.py tests/integration/test_processes.py" ;;
        *) echo "unknown part: $1" >&2; exit 2 ;;
    esac
    # shellcheck disable=SC2086
    docker run --rm --network none --memory 1800m -v "$out:/coverage" \
        -e COVERAGE_FILE="/coverage/.coverage.$1" "$image" \
        pytest $paths -n "${TEST_WORKERS:-2}" -q -p no:cacheprovider --cov --cov-report=
}
report() {
    docker run --rm --network none -v "$out:/coverage" -e COVERAGE_FILE=/tmp/.coverage "$image" \
        sh -c 'coverage combine -q --keep /coverage && coverage html -q -d /coverage/html \
            && coverage report --format="$0" --fail-under=85' "${REPORT_FORMAT:-text}"
}

mkdir -p "$out" && chmod 777 "$out"
if [ "${1:-}" != report ] || ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build --quiet --target test -t "$image" . >/dev/null
fi
case "${1:-}" in
    report) report ;;
    "")
        rm -rf "$out"/.coverage.* "$out"/*.log
        pids=""
        for name in unit engines bot; do
            part "$name" >"$out/$name.log" 2>&1 &
            pids="$pids $!"
        done
        failed=0
        for pid in $pids; do wait "$pid" || failed=1; done
        for name in unit engines bot; do echo "== $name"; tail -n 3 "$out/$name.log"; done
        [ "$failed" -eq 0 ] || { echo "Tests failed, see $out/*.log" >&2; exit 1; }
        report
        ;;
    *) part "$1" ;;
esac
