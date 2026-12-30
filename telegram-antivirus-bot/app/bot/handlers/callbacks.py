"""Inline button dispatch and report downloads."""

import asyncio
import re

from telegram import InputFile, Update

from app.bot.context import Context, language, services, user_id_of
from app.bot.handlers import admin, common
from app.bot.report_pdf import render_pdf
from app.bot.translations import t
from app.database.repositories import jobs
from app.services.report_service import to_json

_DATA = re.compile(r"([a-z]{3,6}):([A-Za-z0-9-]{1,32})")


async def on_button(update: Update, context: Context) -> None:
    query = update.callback_query
    if query is None:
        return
    await query.answer()
    # Clients can send arbitrary callback data, so it is parsed strictly and
    # every action checks ownership or administrator rights itself.
    match = _DATA.fullmatch(query.data or "")
    if match is None:
        return
    action, argument = match.groups()
    if action == "lang":
        await common.language_button(update, context, argument)
    elif action == "set":
        await common.settings_button(update, context, argument)
    elif action == "del":
        await common.delete_button(update, context, argument)
    elif action == "cancel":
        await common.cancel_button(update, context, argument)
    elif action == "hist":
        await common.history(update, context, argument)
    elif action == "rep":
        await common.show_report(update, context, argument)
    elif action in ("json", "pdf"):
        await _send_file(update, context, action, argument)
    elif action == "adm":
        await admin.admin_button(update, context, argument)


async def _send_file(update: Update, context: Context, kind: str, scan_id: str) -> None:
    lang, message = language(context), update.effective_message
    async with services(context).database.session() as session:
        report = await jobs.report_for_user(session, user_id_of(update), scan_id)
    if message is None:
        return
    if report is None:
        await message.reply_text(t(lang, "report_missing"))
        return
    if kind == "json":
        content = to_json(report)
    else:
        content = await asyncio.to_thread(render_pdf, report, lang)
    await message.reply_document(InputFile(content, filename=f"scan-{report.scan_id}.{kind}"))
