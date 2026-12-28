"""In-memory clamd that speaks the real wire protocol."""

import asyncio
import struct

from tests.fixtures.samples import eicar

VERSION = "ClamAV 1.5.5/28219/Mon Dec 28 08:26:00 2026"


class FakeClamd:
    def __init__(self) -> None:
        self.version = VERSION
        self.reply_delay = 0.0
        self.stream_limit = 50 * 1024 * 1024
        self.replies: dict[bytes, str] = {}  # content fragment -> reply
        self.scans = 0
        self.reloads = 0
        self.port = 0
        self._server: asyncio.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            command = (await reader.readuntil(b"\0")).decode().strip("z\0")
            if command == "INSTREAM":
                reply = await self._stream(reader)
            elif command == "RELOAD":
                self.reloads += 1
                reply = "RELOADING"
            else:
                reply = {"PING": "PONG", "VERSION": self.version}[command]
            await asyncio.sleep(self.reply_delay)
            writer.write(reply.encode() + b"\0")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def _stream(self, reader: asyncio.StreamReader) -> str:
        self.scans += 1
        data = b""
        while size := struct.unpack("!I", await reader.readexactly(4))[0]:
            data += await reader.readexactly(size)
            if len(data) > self.stream_limit:
                return "INSTREAM size limit exceeded. ERROR"
        for fragment, reply in self.replies.items():
            if fragment in data:
                return reply
        if data.startswith(eicar()):
            return "stream: Eicar-Test-Signature FOUND"
        return "stream: OK"
