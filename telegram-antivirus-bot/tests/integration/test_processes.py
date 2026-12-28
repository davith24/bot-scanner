"""The real entry points: bot in development mode, and bot plus arq worker."""

import asyncio
import threading
import time
from http.server import ThreadingHTTPServer

import httpx
import pytest
from fakeredis import TcpFakeServer
from pydantic import SecretStr

from app import main
from app.workers import arq_worker
from tests.conftest import USER
from tests.e2e import fake_telegram
from tests.fixtures import samples


@pytest.fixture
def telegram():
    for store in (fake_telegram.updates, fake_telegram.calls, fake_telegram.files):
        store.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), fake_telegram.Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture
def redis_url():
    server = TcpFakeServer(("127.0.0.1", 0), server_type="redis")
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"redis://127.0.0.1:{server.server_address[1]}/0"
    server.shutdown()


async def report_for(telegram, name, content):
    async with httpx.AsyncClient(base_url=telegram) as client:
        await client.post("/control/upload", params={"user": USER, "name": name}, content=content)
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            for call in (await client.get("/control/calls")).json():
                if call["method"] == "sendMessage" and "Recommended action" in call["text"]:
                    return call["text"]
            await asyncio.sleep(0.2)
    raise AssertionError("no report was delivered")


async def test_development_mode_from_start_to_shutdown(settings, database, telegram):
    configured = settings.model_copy(update={"telegram_api_base_url": telegram})
    stop = asyncio.Event()
    bot = asyncio.create_task(main.run(configured, stop))
    report = await report_for(telegram, "e.com", samples.eicar())
    assert "MALICIOUS" in report
    stop.set()
    await asyncio.wait_for(bot, 30)
    assert list(settings.quarantine_dir.iterdir()) == []


async def test_separate_worker_over_redis(
    settings, database, telegram, redis_url, monkeypatch, tmp_path
):
    configured = settings.model_copy(
        update={
            "telegram_api_base_url": telegram,
            "redis_url": SecretStr(redis_url),
            "state_dir": tmp_path / "bot-state",
        }
    )
    worker_settings = configured.model_copy(update={"state_dir": settings.state_dir})
    monkeypatch.setattr(arq_worker, "get_settings", lambda: worker_settings)
    monkeypatch.setattr(arq_worker, "configure_logging", lambda *_: None)
    stop = asyncio.Event()
    worker = asyncio.create_task(arq_worker.run())
    bot = asyncio.create_task(main.run(configured, stop))
    try:
        report = await report_for(telegram, "a.txt", b"plain text")
        assert "NO THREATS DETECTED" in report
    finally:
        stop.set()
        await asyncio.wait_for(bot, 30)
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
