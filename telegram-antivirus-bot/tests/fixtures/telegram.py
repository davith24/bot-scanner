"""Drives the real bot application with a recording Bot API transport."""

import json
from collections.abc import Callable
from typing import Any

from telegram import Update
from telegram.request import BaseRequest

BOT_USER = {"id": 42, "is_bot": True, "first_name": "Scanner", "username": "scanner_test_bot"}


class RecordingRequest(BaseRequest):
    """Replaces the HTTP layer; everything above it is the production code path."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.files: dict[str, bytes] = {}
        self.failures: dict[str, list[Exception]] = {}
        self._message_id = 1000

    @property
    def read_timeout(self) -> float:
        return 5

    async def initialize(self) -> None: ...

    async def shutdown(self) -> None: ...

    async def do_request(self, url: str, method: str, request_data=None, **_: Any):  # type: ignore[no-untyped-def]
        if "/file/" in url:
            return 200, self.files[url.rsplit("/", 1)[-1]]
        name = url.rsplit("/", 1)[-1]
        data = dict(request_data.parameters) if request_data else {}
        if request_data and request_data.contains_files:
            data["_files"] = {k: v[:2] for k, v in request_data.multipart_data.items()}
        if self.failures.get(name):
            raise self.failures[name].pop(0)
        self.calls.append((name, data))
        return 200, json.dumps({"ok": True, "result": self._result(name, data)}).encode()

    def _result(self, name: str, data: dict[str, Any]) -> Any:
        if name == "getMe":
            return BOT_USER
        if name == "getFile":
            file_id = data["file_id"]
            size = len(self.files[file_id])
            return {
                "file_id": file_id, "file_unique_id": file_id,
                "file_path": f"https://example.invalid/file/{file_id}", "file_size": size,
            }  # fmt: skip
        if name in ("sendMessage", "editMessageText", "sendDocument"):
            self._message_id += 1
            return {
                "message_id": int(data.get("message_id", self._message_id)),
                "date": 1, "chat": {"id": int(data["chat_id"]), "type": "private"}, "text": "x",
            }  # fmt: skip
        return True

    def sent(self, name: str = "sendMessage") -> list[dict[str, Any]]:
        return [data for call, data in self.calls if call == name]

    def texts(self) -> list[str]:
        return [
            data["text"] for call, data in self.calls if call in ("sendMessage", "editMessageText")
        ]


class Client:
    """A Telegram user talking to the bot."""

    def __init__(self, application: Any, request: RecordingRequest) -> None:
        self.application = application
        self.request = request
        self._update_id = 0

    async def _feed(self, body: dict[str, Any]) -> None:
        self._update_id += 1
        update = Update.de_json({"update_id": self._update_id, **body}, self.application.bot)
        await self.application.process_update(update)

    def _message(self, user: int, chat_type: str, lang: str, **content: Any) -> dict[str, Any]:
        return {
            "message_id": self._update_id + 1,
            "date": 1,
            "chat": {"id": user if chat_type == "private" else -5, "type": chat_type},
            "from": {"id": user, "is_bot": False, "first_name": "Test", "language_code": lang},
            **content,
        }

    async def text(self, user: int, text: str, *, chat: str = "private", lang: str = "en") -> None:
        entities = (
            [{"type": "bot_command", "offset": 0, "length": len(text.split()[0])}]
            if text.startswith("/")
            else []
        )
        await self._feed({"message": self._message(user, chat, lang, text=text, entities=entities)})

    async def file(
        self,
        user: int,
        name: str,
        content: bytes,
        *,
        size: int | None = None,
        reply_command: str = "",
    ) -> None:
        file_id = f"file{self._update_id}"
        self.request.files[file_id] = content
        document = {
            "file_id": file_id, "file_unique_id": file_id, "file_name": name,
            "file_size": len(content) if size is None else size,
        }  # fmt: skip
        message = self._message(user, "private", "en", document=document)
        if reply_command:
            message = self._message(
                user, "private", "en", text=reply_command, reply_to_message=message,
                entities=[{"type": "bot_command", "offset": 0, "length": len(reply_command)}],
            )  # fmt: skip
        await self._feed({"message": message})

    async def press(self, user: int, data: str, *, rows: int = 1) -> None:
        keyboard = [[{"text": "x", "callback_data": "x"}]] * rows
        message = {
            "message_id": 5, "date": 1, "chat": {"id": user, "type": "private"}, "text": "x",
            "reply_markup": {"inline_keyboard": keyboard},
        }  # fmt: skip
        query = {
            "id": "1", "chat_instance": "1", "data": data, "message": message,
            "from": {"id": user, "is_bot": False, "first_name": "Test", "language_code": "en"},
        }  # fmt: skip
        await self._feed({"callback_query": query})


Factory = Callable[..., Client]
