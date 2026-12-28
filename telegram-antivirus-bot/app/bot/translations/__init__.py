"""User-facing text in English and Khmer."""

from app.bot.translations.en import MESSAGES as EN
from app.bot.translations.km import MESSAGES as KM

LANGUAGES: dict[str, dict[str, str]] = {"en": EN, "km": KM}
LANGUAGE_NAMES = {"en": "English", "km": "ភាសាខ្មែរ"}
DEFAULT_LANGUAGE = "en"


def t(language: str, key: str, **params: object) -> str:
    """Translate ``key``; falls back to English, never raises for a missing key."""
    text = LANGUAGES.get(language, EN).get(key) or EN.get(key, key)
    return text.format(**params) if params else text
