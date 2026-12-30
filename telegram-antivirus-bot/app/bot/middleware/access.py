"""Access guard that runs before every other handler."""

from telegram import Update
from telegram.constants import ChatType, ParseMode
from telegram.error import TelegramError
from telegram.ext import ApplicationHandlerStop

from app.bot.context import Context, services
from app.bot.translations import LANGUAGES, t
from app.core.logging import get_logger
from app.core.security import RateLimiter, is_authorized
from app.database.repositories import users

log = get_logger(__name__)
# Refusals are answered sparingly so that the bot cannot be used to send spam.
_notices = RateLimiter(per_minute=3)


async def guard(update: Update, context: Context) -> None:
    """Stop unauthorized, excessive and group updates.

    python-telegram-bot continues with the next handler group when a handler
    raises an ordinary exception, so every failure here must end in
    ``ApplicationHandlerStop``; otherwise a database outage would open the bot.
    """
    try:
        allowed = await _check(update, context)
    except Exception:
        log.exception("access_check_failed")
        await _notify(update, "error", "en")
        raise ApplicationHandlerStop from None
    if not allowed:
        raise ApplicationHandlerStop


async def _check(update: Update, context: Context) -> bool:
    user, chat = update.effective_user, update.effective_chat
    # Reports are private, so the bot only works in private chats.
    if user is None or chat is None or chat.type != ChatType.PRIVATE:
        return False
    deps = services(context)
    fallback = (user.language_code or "en").split("-")[0]
    fallback = fallback if fallback in LANGUAGES else "en"
    if not deps.limiter.allow(user.id):
        await _notify(update, "slow_down", (context.user_data or {}).get("language", fallback))
        return False
    async with deps.database.session() as session:
        access = await users.get_access(session, user.id)
        authorized = is_authorized(deps.settings, user.id, access)
        if authorized:
            await users.ensure_user(session, user.id)
            # A new user starts with the language of their Telegram client.
            preferences = await users.ensure_preferences(session, user.id, fallback)
            language = preferences.language
        else:
            language = fallback
            if _notices.allow(user.id):
                users.audit(session, user.id, "access", outcome="denied")
    if context.user_data is not None:
        context.user_data["language"] = language
    if not authorized:
        log.info("access_denied")
        await _notify(update, "denied", language, user_id=user.id)
    return authorized


async def _notify(update: Update, key: str, language: str, **params: object) -> None:
    user = update.effective_user
    try:
        if update.callback_query is not None:
            await update.callback_query.answer(t(language, "slow_down" if key != "error" else key))
        elif update.effective_message is not None and user and _notices.allow(-user.id):
            await update.effective_message.reply_text(
                t(language, key, **params), parse_mode=ParseMode.HTML
            )
    except TelegramError as exc:
        log.warning("notice_not_sent", error=type(exc).__name__)
