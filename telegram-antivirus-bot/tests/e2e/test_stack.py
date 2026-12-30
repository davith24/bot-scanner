"""Runs against the real containers. Start with ``scripts/e2e.sh``."""

import json
import os
import subprocess
import time

import httpx
import pytest

from tests.fixtures import samples

pytestmark = pytest.mark.e2e
TELEGRAM = os.environ.get("E2E_TELEGRAM", "http://127.0.0.1:28081")
API = os.environ.get("E2E_API", "http://127.0.0.1:28080")
USER, OTHER, ADMIN, STRANGER = 1001, 1002, 9001, 6666


@pytest.fixture(scope="module", autouse=True)
def stack():
    try:
        httpx.get(f"{API}/health/live", timeout=3).raise_for_status()
    except httpx.HTTPError:
        pytest.skip("the end-to-end stack is not running")


def calls():
    return httpx.get(f"{TELEGRAM}/control/calls", timeout=10).json()


def wait_for(predicate, seen=0, seconds=90):
    deadline = time.time() + seconds
    while time.time() < deadline:
        for call in calls()[seen:]:
            if predicate(call):
                return call
        time.sleep(0.5)
    raise AssertionError(f"no matching call; last: {calls()[seen:][-3:]}")


def upload(user, name, content):
    """Upload a file and return the text of the final report."""
    seen = len(calls())
    params = {"user": user, "name": name}
    httpx.post(f"{TELEGRAM}/control/upload", params=params, content=content, timeout=30)
    return wait_for(
        lambda c: (
            c["method"] == "sendMessage"
            and "Recommended action" in c["text"]
            and f"</b> {name}\n" in c["text"]
        ),
        seen,
    )["text"]


def say(user, text, expect, seconds=30):
    seen = len(calls())
    httpx.post(f"{TELEGRAM}/control/text", params={"user": user, "text": text}, timeout=10)
    return wait_for(lambda c: expect in c.get("text", ""), seen, seconds)["text"]


def compose(*args, check=True):
    command = [
        "docker", "compose", "-p", "telegram-antivirus-e2e", "--env-file", "tests/e2e/test.env",
        "-f", "docker-compose.yml", "-f", "tests/e2e/compose.yml", *args,
    ]  # fmt: skip
    return subprocess.run(command, capture_output=True, text=True, check=check, timeout=120)


def execute(service, code):
    return compose("exec", "-T", service, "python", "-c", code, check=False)


def test_services_are_healthy():
    ready = httpx.get(f"{API}/health/ready", timeout=10)
    assert ready.status_code == 200, ready.text
    assert httpx.get(f"{API}/metrics", timeout=10).status_code == 401
    metrics = httpx.get(f"{API}/metrics", headers={"Authorization": "Bearer e2e-only"}, timeout=10)
    engines = {e["engine"]: e for e in metrics.json()["engines"]}
    assert all(e["available"] for e in engines.values()), engines
    assert engines["clamav"]["signature_version"]


@pytest.mark.parametrize(
    ("name", "content", "verdict"),
    [
        ("notes.txt", b"hello from the end-to-end test\n", "NO THREATS DETECTED"),
        ("paper.pdf", samples.pdf(), "NO THREATS DETECTED"),
        ("letter.docx", samples.word_document("e2e"), "NO THREATS DETECTED"),
        ("tool.exe", samples.minimal_pe(), "NO THREATS DETECTED"),
        ("eicar.com", samples.eicar(), "MALICIOUS"),
        ("nested.zip", samples.nested_zip(3, samples.eicar()), "MALICIOUS"),
        ("locked.zip", samples.encrypted_zip({"a.txt": b"hidden"}), "ENCRYPTED"),
        ("slip.zip", samples.zip_of({"../../x": "x"}), "SUSPICIOUS"),
        ("bomb.zip", samples.zip_of({"z": bytes(30_000_000)}), "PARTIALLY SCANNED"),
        ("random.xyz", samples.unknown_binary(), "UNSUPPORTED"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_scan_verdicts(name, content, verdict):
    report = upload(USER, name, content)
    assert verdict in report.split("\n")[0], report


def test_eicar_is_found_by_real_clamav():
    report = upload(USER, "second.com", samples.eicar())
    assert "ClamAV antivirus" in report.split("Engines")[0], report


def test_identical_file_is_reused_for_another_user():
    content = samples.word_document("cache")
    assert "reused" not in upload(USER, "first.docx", content)
    second = upload(OTHER, "second.docx", content)
    assert "reused" in second
    assert "first.docx" not in second


def test_access_and_commands():
    say(STRANGER, "/start", "do not have access")
    say(USER, "/history", "Your scans")
    say(USER, "/admin", "for administrators")
    assert "6 of 6" in say(ADMIN, "/admin", "Administration")
    say(ADMIN, "/health", "Engine status")
    say(ADMIN, "/stats", "Statistics")


def test_parallel_uploads():
    seen = len(calls())
    for index, user in enumerate((USER, USER, OTHER, OTHER)):
        content = samples.eicar() if index % 2 else b"parallel %d" % index
        params = {"user": user, "name": f"p{index}.bin"}
        httpx.post(f"{TELEGRAM}/control/upload", params=params, content=content, timeout=30)
    for index in range(4):
        title = "MALICIOUS" if index % 2 else "NO THREATS"
        wait_for(
            lambda c, i=index, t=title: c["method"] == "sendMessage"
            and f"p{i}.bin" in c["text"] and t in c["text"].split("\n")[0], seen,
        )  # fmt: skip


def test_uploads_are_deleted():
    result = execute("worker", "import os; print(os.listdir('/quarantine'))")
    assert result.stdout.strip() == "[]", result.stderr


def test_worker_is_locked_down():
    code = (
        "import json, os, socket\n"
        "facts = {'uid': os.getuid(), 'token': 'TELEGRAM_BOT_TOKEN' in os.environ}\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 443), 3); facts['internet'] = True\n"
        "except OSError:\n"
        "    facts['internet'] = False\n"
        "try:\n"
        "    open('/srv/app/x', 'w'); facts['writable'] = True\n"
        "except OSError:\n"
        "    facts['writable'] = False\n"
        "path = '/quarantine/probe'\n"
        "open(path, 'w').write('#!/bin/sh\\n'); os.chmod(path, 0o700)\n"
        "try:\n"
        "    os.posix_spawn(path, [path], {}); facts['exec'] = True\n"
        "except OSError:\n"
        "    facts['exec'] = False\n"
        "os.unlink(path)\n"
        "caps = [l.split()[1] for l in open('/proc/self/status') if l.startswith('CapEff')]\n"
        "facts['capabilities'] = int(caps[0], 16)\n"
        "print(json.dumps(facts))"
    )
    result = execute("worker", code)
    assert json.loads(result.stdout) == {
        "uid": 1000, "token": False, "internet": False, "writable": False,
        "exec": False, "capabilities": 0,
    }, result.stderr  # fmt: skip


def test_logs_contain_no_token():
    assert "e2e-token" not in compose("logs").stdout


def test_worker_restart_does_not_lose_jobs():
    compose("stop", "worker")
    seen = len(calls())
    params = {"user": USER, "name": "waiting.txt"}
    httpx.post(f"{TELEGRAM}/control/upload", params=params, content=b"waiting", timeout=30)
    wait_for(lambda c: "Waiting for a free scanner" in c.get("text", ""), seen, 20)
    compose("start", "worker")
    wait_for(
        lambda c: c["method"] == "sendMessage" and "waiting.txt" in c["text"]
        and "NO THREATS" in c["text"], seen, 90,
    )  # fmt: skip


def test_clamav_outage_is_not_reported_as_clean():
    compose("stop", "clamav")
    try:
        report = upload(USER, "outage.txt", b"no antivirus available")
        assert "PARTIALLY SCANNED" in report
        assert "Unavailable or failed engines" in report
    finally:
        compose("up", "-d", "--wait", "clamav")
    assert "NO THREATS" in upload(USER, "outage.txt", b"no antivirus available")


def test_signature_update_through_the_updater():
    say(ADMIN, "/update", "Update requested")
    seen = len(calls())
    result = wait_for(
        lambda c: "Virus definitions: version" in c.get("text", "")
        or "update failed" in c.get("text", ""), max(0, seen - 2), 240,
    )  # fmt: skip
    assert "✅" in result["text"], result
