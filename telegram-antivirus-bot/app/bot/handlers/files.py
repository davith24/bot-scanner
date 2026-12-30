"""File uploads."""

import contextlib
from dataclasses import dataclass
from pathlib import Path

from telegram import ForceReply, Message, Update
from telegram.constants import ParseMode
from telegram.error import TelegramError

from app.bot.context import Context, language, services, user_id_of
from app.bot.report_text import progress_text
from app.bot.translations import t
from app.core.exceptions import FileRejectedError
from app.core.security import sanitize_filename


@dataclass(frozen=True, slots=True)
class Attachment:
    file_id: str
    size: int | None
    name: str


def attachment_of(message: Message) -> Attachment | None:
    """Find the file in a message, whichever way it was sent."""
    if message.photo:
        photo = message.photo[-1]  # largest version
        return Attachment(photo.file_id, photo.file_size, "photo.jpg")
    for item, fallback in (
        (message.document, "file"),
        (message.video, "video.mp4"),
        (message.audio, "audio.mp3"),
        (message.animation, "animation.mp4"),
        (message.voice, "voice.ogg"),
        (message.video_note, "video_note.mp4"),
        (message.sticker, "sticker.webp"),
    ):
        if item is not None:
            name = sanitize_filename(getattr(item, "file_name", None), fallback)
            return Attachment(item.file_id, item.file_size, name)
    return None


async def scan_command(update: Update, context: Context) -> None:
    message = update.effective_message
    if message is None:
        return
    if message.reply_to_message and attachment_of(message.reply_to_message):
        await _accept(update, context, message.reply_to_message)
        return
    text = t(language(context), "scan_prompt", limit=services(context).intake.limit_mb)
    await message.reply_text(text, reply_markup=ForceReply())


async def upload(update: Update, context: Context) -> None:
    if update.effective_message is not None:
        await _accept(update, context, update.effective_message)


async def other_message(update: Update, context: Context) -> None:
    if update.effective_message is not None:
        await update.effective_message.reply_text(t(language(context), "send_file_hint"))


async def _accept(update: Update, context: Context, source: Message) -> None:
    attachment = attachment_of(source)
    message = update.effective_message
    if attachment is None or message is None:
        return
    lang, intake, user_id = language(context), services(context).intake, user_id_of(update)
    try:
        await intake.admit(user_id, attachment.size)
    except FileRejectedError as exc:
        await message.reply_text(t(lang, exc.code, **exc.params), parse_mode=ParseMode.HTML)
        return
    try:
        progress = await message.reply_text(
            progress_text(lang, attachment.name, "received"),
            parse_mode=ParseMode.HTML,
            do_quote=True,
        )

        async def download(path: Path) -> None:
            remote = await context.bot.get_file(attachment.file_id)
            intake.check_size(remote.file_size)
            await remote.download_to_drive(path)

        async def downloaded() -> None:
            with contextlib.suppress(TelegramError):
                await progress.edit_text(
                    progress_text(lang, attachment.name, "downloaded"), parse_mode=ParseMode.HTML
                )

        try:
            await intake.submit(
                user_id=user_id,
                chat_id=message.chat_id,
                message_id=progress.message_id,
                filename=attachment.name,
                download=download,
                on_downloaded=downloaded,
            )
        except FileRejectedError as exc:
            await progress.edit_text(t(lang, exc.code, **exc.params), parse_mode=ParseMode.HTML)
    finally:
        intake.release(user_id)
