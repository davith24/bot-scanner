"""Services shared by all handlers."""

from dataclasses import dataclass
from typing import cast

from telegram import Update
from telegram.ext import ContextTypes

from app.bot.translations import DEFAULT_LANGUAGE
from app.core.config import Settings
from app.core.security import RateLimiter
from app.database.session import Database
from app.services.file_service import Quarantine
from app.services.intake_service import IntakeService

Context = ContextTypes.DEFAULT_TYPE
PROVIDER_NAMES = {"malwarebazaar": "MalwareBazaar", "virustotal": "VirusTotal"}


@dataclass(slots=True)
class Services:
    settings: Settings
    database: Database
    quarantine: Quarantine
    intake: IntakeService
    limiter: RateLimiter

    @property
    def provider_name(self) -> str:
        return PROVIDER_NAMES.get(self.settings.optional_reputation_provider, "")


def services(context: Context) -> Services:
    return cast(Services, context.bot_data["services"])


def language(context: Context) -> str:
    """Language loaded by the access guard for the current user."""
    data = context.user_data or {}
    return str(data.get("language", DEFAULT_LANGUAGE))


def user_id_of(update: Update) -> int:
    user = update.effective_user
    if user is None:
        raise ValueError("update has no user")
    return user.id
