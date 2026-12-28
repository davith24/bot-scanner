"""Assembles the Telegram application."""

from telegram import BotCommand, BotCommandScopeAllPrivateChats, Update
from telegram.error import TelegramError
from telegram.ext import (
    AIORateLimiter,
    Application,
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    MessageHandler,
    TypeHandler,
    filters,
)

from app.bot.context import Context, Services, language
from app.bot.handlers import admin, callbacks, common, files
from app.bot.middleware.access import guard
from app.bot.translations import t
from app.core.config import Settings
from app.core.logging import get_logger

log = get_logger(__name__)
ALLOWED_UPDATES = [Update.MESSAGE, Update.CALLBACK_QUERY]
UPLOADS = (
    filters.Document.ALL
    | filters.PHOTO
    | filters.VIDEO
    | filters.AUDIO
    | filters.ANIMATION
    | filters.VOICE
    | filters.VIDEO_NOTE
    | filters.Sticker.ALL
)

COMMANDS = {
    "en": {
        "start": "Introduction",
        "help": "Commands and supported files",
        "scan": "Check a file",
        "status": "Scans in progress",
        "history": "Earlier scans",
        "report": "Show a report",
        "cancel": "Cancel pending scans",
        "settings": "Language and options",
        "privacy": "What is stored",
    },
    "km": {
        "start": "ការណែនាំ",
        "help": "ពាក្យបញ្ជា និងឯកសារដែលគាំទ្រ",
        "scan": "ពិនិត្យឯកសារ",
        "status": "ការស្កេនកំពុងដំណើរការ",
        "history": "ប្រវត្តិស្កេន",
        "report": "បង្ហាញរបាយការណ៍",
        "cancel": "បោះបង់ការស្កេន",
        "settings": "ភាសា និងជម្រើស",
        "privacy": "អ្វីដែលត្រូវបានរក្សាទុក",
    },
}


def build_application(settings: Settings, deps: Services) -> Application:  # type: ignore[type-arg]
    token = settings.require_bot_token()
    base = settings.telegram_api_base_url.rstrip("/")
    application = (
        ApplicationBuilder()
        .token(token)
        .base_url(f"{base}/bot")
        .base_file_url(f"{base}/file/bot")
        .local_mode(settings.telegram_local_mode)
        .rate_limiter(AIORateLimiter(max_retries=3))
        .concurrent_updates(32)
        .connect_timeout(10)
        .read_timeout(60)
        .write_timeout(60)
        .build()
    )
    application.bot_data["services"] = deps
    application.add_handler(TypeHandler(Update, guard), group=-1)
    private = filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE
    for name, handler in (
        ("start", common.start),
        ("help", common.help_command),
        ("scan", files.scan_command),
        ("status", common.status),
        ("history", common.history),
        ("report", common.report),
        ("cancel", common.cancel),
        ("privacy", common.privacy),
        ("settings", common.settings),
        ("admin", admin.admin),
        ("health", admin.health),
        ("stats", admin.stats),
        ("update", admin.update_signatures),
    ):
        application.add_handler(CommandHandler(name, handler, filters=private))
    application.add_handler(MessageHandler(private & UPLOADS, files.upload))
    application.add_handler(MessageHandler(private, files.other_message))
    application.add_handler(CallbackQueryHandler(callbacks.on_button))
    application.add_error_handler(on_error)
    return application


async def on_error(update: object, context: Context) -> None:
    log.error("handler_failed", exc_info=context.error)
    if isinstance(update, Update) and update.effective_message is not None:
        try:
            await update.effective_message.reply_text(t(language(context), "error"))
        except TelegramError:
            log.warning("error_notice_not_sent")


async def publish_commands(application: Application) -> None:  # type: ignore[type-arg]
    """Fill the command menu. Purely cosmetic, so failures are not fatal."""
    scope = BotCommandScopeAllPrivateChats()
    try:
        for code, commands in COMMANDS.items():
            await application.bot.set_my_commands(
                [BotCommand(name, text) for name, text in commands.items()],
                scope=scope,
                language_code=None if code == "en" else code,
            )
    except TelegramError as exc:
        log.warning("command_menu_not_published", error=type(exc).__name__)
