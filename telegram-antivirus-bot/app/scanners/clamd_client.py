"""Minimal asyncio client for the clamd TCP protocol.

The ``clamd`` package on PyPI dates from 2014, is synchronous and relies on the
removed ``pkg_resources`` module, so the four commands needed here are
implemented directly from the clamd(8) protocol description.
"""

import asyncio
import contextlib
import struct
from collections.abc import AsyncIterator
from pathlib import Path

from app.core.exceptions import EngineProtocolError, EngineTimeoutError, EngineUnavailableError

_CHUNK = 128 * 1024
_MAX_REPLY = 64 * 1024


class ClamdClient:
    def __init__(self, host: str, port: int, connect_timeout: float) -> None:
        self._host = host
        self._port = port
        self._connect_timeout = connect_timeout

    @contextlib.asynccontextmanager
    async def _connection(
        self, timeout: float
    ) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
        writer: asyncio.StreamWriter | None = None
        connected = False
        try:
            async with asyncio.timeout(timeout):
                async with asyncio.timeout(min(self._connect_timeout, timeout)):
                    reader, writer = await asyncio.open_connection(self._host, self._port)
                connected = True
                yield reader, writer
        except TimeoutError as exc:
            if not connected:
                raise EngineUnavailableError("clamd did not accept the connection") from exc
            raise EngineTimeoutError("clamd did not answer in time") from exc
        except OSError as exc:
            raise EngineUnavailableError(f"clamd is unreachable: {type(exc).__name__}") from exc
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()

    @staticmethod
    async def _reply(reader: asyncio.StreamReader) -> str:
        data = await reader.read(_MAX_REPLY)
        while data and not data.endswith(b"\0") and len(data) < _MAX_REPLY:
            chunk = await reader.read(_MAX_REPLY)
            if not chunk:
                break
            data += chunk
        if not data:
            raise EngineProtocolError("clamd closed the connection without a reply")
        return data.rstrip(b"\0\n").decode("utf-8", "replace")

    async def command(self, name: str, timeout: float = 10.0) -> str:
        async with self._connection(timeout) as (reader, writer):
            writer.write(f"z{name}\0".encode())
            await writer.drain()
            return await self._reply(reader)

    async def ping(self) -> bool:
        return await self.command("PING") == "PONG"

    async def version(self) -> str:
        return await self.command("VERSION")

    async def reload(self) -> None:
        reply = await self.command("RELOAD")
        if reply != "RELOADING":
            raise EngineProtocolError(f"unexpected reply to RELOAD: {reply[:80]}")

    async def scan_file(self, path: Path, timeout: float) -> str:
        """Stream a file with INSTREAM and return clamd's verdict line."""
        async with self._connection(timeout) as (reader, writer):
            try:
                writer.write(b"zINSTREAM\0")
                with path.open("rb") as handle:
                    while chunk := handle.read(_CHUNK):
                        writer.write(struct.pack("!I", len(chunk)) + chunk)
                        await writer.drain()
                writer.write(struct.pack("!I", 0))
                await writer.drain()
            except (BrokenPipeError, ConnectionResetError):
                # clamd stops reading once StreamMaxLength is exceeded, after
                # queueing an explanatory reply that is read below.
                pass
            return await self._reply(reader)
