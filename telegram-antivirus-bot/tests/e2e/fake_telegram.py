"""Stand-in for the Telegram Bot API, used by the Docker Compose end-to-end test.

Speaks enough of the HTTP protocol for the unmodified bot. The ``/control``
endpoints let the test act as Telegram users. Standard library only.
"""

import itertools
import json
import threading
import time
from email import message_from_bytes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, urlparse

lock = threading.Condition()
numbers = itertools.count(1)
updates: list[dict] = []
calls: list[dict] = []
files: dict[str, bytes] = {}


def push(user: int, content: dict) -> None:
    with lock:
        number = next(numbers)
        message = {
            "message_id": number, "date": int(time.time()),
            "chat": {"id": user, "type": "private"},
            "from": {"id": user, "is_bot": False, "first_name": "E2E", "language_code": "en"},
            **content,
        }  # fmt: skip
        updates.append({"update_id": number, "message": message})
        lock.notify_all()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_: object) -> None: ...

    def _body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def _send(self, data: bytes, kind: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, value: object) -> None:
        self._send(json.dumps(value).encode())

    def do_GET(self) -> None:
        url = urlparse(self.path)
        if url.path.startswith("/file/"):
            self._send(files[url.path.rsplit("/", 1)[-1]], "application/octet-stream")
        elif url.path == "/control/calls":
            with lock:
                self._json(calls)
        else:
            self.do_POST()

    def do_POST(self) -> None:
        url, body = urlparse(self.path), self._body()
        if url.path.startswith("/control/"):
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            user = int(query["user"])
            if url.path == "/control/upload":
                file_id = f"F{len(files) + 1}"
                files[file_id] = body
                document = {
                    "file_id": file_id, "file_unique_id": file_id,
                    "file_name": query["name"], "file_size": len(body),
                }  # fmt: skip
                push(user, {"document": document})
            else:
                text = query["text"]
                entity = {"type": "bot_command", "offset": 0, "length": len(text.split()[0])}
                push(user, {"text": text, "entities": [entity]})
            self._json({"ok": True})
            return
        method = url.path.rsplit("/", 1)[-1]
        self._json({"ok": True, "result": self._answer(method, self._parameters(body))})

    def _parameters(self, body: bytes) -> dict[str, str]:
        kind = self.headers.get("Content-Type", "")
        if not kind.startswith("multipart/"):
            return dict(parse_qsl(body.decode(), keep_blank_values=True))
        parsed = message_from_bytes(b"Content-Type: " + kind.encode() + b"\r\n\r\n" + body)
        result = {}
        for part in parsed.get_payload():
            name = part.get_param("name", header="content-disposition")
            result[name] = part.get_payload(decode=True).decode("latin-1")
        return result

    def _answer(self, method: str, data: dict[str, str]) -> object:
        if method == "getMe":
            return {"id": 42, "is_bot": True, "first_name": "Scanner", "username": "e2e_bot"}
        if method == "getUpdates":
            offset, deadline = int(data.get("offset", 0)), time.time() + int(data.get("timeout", 0))
            with lock:
                # Like the real API: an offset confirms and forgets older updates.
                updates[:] = [u for u in updates if u["update_id"] >= offset]
                while True:
                    ready = list(updates)
                    if ready or time.time() >= deadline:
                        return ready
                    lock.wait(deadline - time.time())
        if method == "getFile":
            size = len(files[data["file_id"]])
            return {
                "file_id": data["file_id"], "file_unique_id": data["file_id"],
                "file_size": size, "file_path": data["file_id"],
            }  # fmt: skip
        with lock:
            calls.append({"method": method, **data})
            number = 10_000 + len(calls)
        if method in ("sendMessage", "editMessageText", "sendDocument"):
            return {
                "message_id": int(data.get("message_id", number)), "date": 1, "text": "x",
                "chat": {"id": int(data["chat_id"]), "type": "private"},
            }  # fmt: skip
        return True


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
