"""Commands available to every authorized user."""

from html import escape

from telegram import InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest

from app.bot import keyboards
from app.bot.context import Context, language, services, user_id_of
from app.bot.report_text import VERDICT_ICONS, report_text, shorten
from app.bot.translations import LANGUAGES, t
from app.core.logging import get_logger
from app.core.security import is_admin
from app.database.repositories import jobs, users
from app.services.scanning_service import Stage
from app.services.verdict_service import Verdict

log = get_logger(__name__)


async def respond(
    update: Update, text: str, markup: InlineKeyboardMarkup | None = None, *, edit: bool = False
) -> None:
    """Send a message, or edit the one a button belongs to."""
    query = update.callback_query
    if edit and query is not None:
        try:
            await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        except BadRequest as exc:
            if "not modified" not in str(exc).lower():
                raise
        return
    if update.effective_message is not None:
        await update.effective_message.reply_text(
            text, parse_mode=ParseMode.HTML, reply_markup=markup, do_quote=False
        )


async def start(update: Update, context: Context) -> None:
    lang = language(context)
    text = t(lang, "start", limit=services(context).intake.limit_mb)
    await respond(update, text, keyboards.start(lang))


async def help_command(update: Update, context: Context) -> None:
    lang = language(context)
    text = t(lang, "help")
    if is_admin(services(context).settings, user_id_of(update)):
        text += t(lang, "help_admin")
    await respond(update, text)


async def privacy(update: Update, context: Context) -> None:
    lang, deps = language(context), services(context)
    reputation = (
        t(lang, "privacy_rep_on", provider=deps.provider_name)
        if deps.provider_name
        else t(lang, "privacy_rep_off")
    )
    text = t(
        lang,
        "privacy",
        days=deps.settings.report_retention_days,
        audit_days=deps.settings.audit_retention_days,
        reputation=reputation,
    )
    await respond(update, text, keyboards.privacy(lang))


async def status(update: Update, context: Context) -> None:
    lang = language(context)
    async with services(context).database.session() as session:
        active = await jobs.active_jobs(session, user_id_of(update))
    if not active:
        await respond(update, t(lang, "no_active"))
        return
    stage_keys = {s.value: f"step_{s.value}" for s in Stage}
    lines = [t(lang, "active_title"), ""]
    lines += [
        f"⏳ {escape(shorten(job.filename, 60))}\n"
        f"    {t(lang, stage_keys.get(job.stage, 'step_queued'))}\n"
        f"    <code>{job.scan_id}</code>"
        for job in active
    ]
    await respond(update, "\n".join(lines))


async def cancel(update: Update, context: Context) -> None:
    lang = language(context)
    async with services(context).database.session() as session:
        count = await jobs.cancel(session, user_id_of(update))
    key = "cancelled_count" if count else "nothing_to_cancel"
    await respond(update, t(lang, key, count=count))


async def cancel_button(update: Update, context: Context, argument: str) -> None:
    async with services(context).database.session() as session:
        await jobs.cancel(session, user_id_of(update), argument)
    # The notifier updates the progress message.


async def history(update: Update, context: Context, argument: str = "") -> None:
    lang = language(context)
    offset = min(int(argument), 100_000) if argument.isdigit() else 0
    async with services(context).database.session() as session:
        rows, total = await jobs.history(
            session, user_id_of(update), offset, keyboards.HISTORY_PAGE
        )
    edit = bool(argument) and offset > 0
    if not rows:
        await respond(update, t(lang, "history_empty"), edit=edit)
        return
    labels = [
        (
            f"{VERDICT_ICONS[Verdict(row.verdict)]} {row.created_at:%m-%d %H:%M} "
            f"{shorten(row.job.filename, 40)}",
            row,
        )
        for row in rows
    ]
    await respond(
        update,
        t(lang, "history_title", total=total),
        keyboards.history(lang, labels, offset, total),
        edit=edit,
    )


async def report(update: Update, context: Context) -> None:
    argument = context.args[0].strip().upper() if context.args else None
    await show_report(update, context, argument)


async def show_report(update: Update, context: Context, scan_id: str | None) -> None:
    lang, user_id = language(context), user_id_of(update)
    async with services(context).database.session() as session:
        data = await jobs.report_for_user(session, user_id, scan_id)
        preferences = await users.get_preferences(session, user_id)
    if data is None:
        await respond(update, t(lang, "report_missing"))
        return
    await respond(
        update,
        report_text(data, lang, detailed=preferences.detailed_reports),
        keyboards.report_actions(lang, data.scan_id),
    )


async def settings(update: Update, context: Context, *, edit: bool = False) -> None:
    lang, deps = language(context), services(context)
    async with deps.database.session() as session:
        preferences = await users.get_preferences(session, user_id_of(update))
    await respond(
        update,
        t(lang, "settings_title"),
        keyboards.settings(lang, preferences, deps.provider_name),
        edit=edit,
    )


async def settings_button(update: Update, context: Context, argument: str) -> None:
    lang, deps, user_id = language(context), services(context), user_id_of(update)
    async with deps.database.session() as session:
        preferences = await users.get_preferences(session, user_id)
        if argument == "detail":
            await users.update_preferences(
                session, user_id, detailed_reports=not preferences.detailed_reports
            )
        elif argument == "rep" and preferences.reputation_opt_in:
            await users.update_preferences(session, user_id, reputation_opt_in=False)
        elif argument == "rep-yes" and deps.provider_name:
            await users.update_preferences(session, user_id, reputation_opt_in=True)
            users.audit(session, user_id, "reputation_opt_in")
        elif argument == "rep" and deps.provider_name:
            await respond(
                update,
                t(lang, "rep_consent", provider=deps.provider_name),
                keyboards.confirm(lang, "rep_yes", "set:rep-yes", "rep_no", "set:show"),
                edit=True,
            )
            return
    await settings(update, context, edit=True)


async def language_button(update: Update, context: Context, argument: str) -> None:
    if argument not in LANGUAGES:
        return
    async with services(context).database.session() as session:
        await users.update_preferences(session, user_id_of(update), language=argument)
    if context.user_data is not None:
        context.user_data["language"] = argument
    message = update.effective_message
    # The language buttons appear below both the welcome text and the settings.
    keyboard = getattr(message, "reply_markup", None)
    if keyboard is not None and len(keyboard.inline_keyboard) == 1:
        text = t(argument, "start", limit=services(context).intake.limit_mb)
        await respond(update, text, keyboards.start(argument), edit=True)
    else:
        await settings(update, context, edit=True)


async def delete_button(update: Update, context: Context, argument: str) -> None:
    lang, user_id = language(context), user_id_of(update)
    if argument == "ask":
        await respond(
            update,
            t(lang, "delete_confirm"),
            keyboards.confirm(lang, "delete_yes", "del:yes", "delete_no", "del:no"),
        )
    elif argument == "yes":
        async with services(context).database.session() as session:
            count = await users.delete_history(session, user_id)
            users.audit(session, user_id, "history_deleted", target=str(count))
        await respond(update, t(lang, "deleted", count=count), edit=True)
    else:
        await respond(update, t(lang, "delete_kept"), edit=True)
