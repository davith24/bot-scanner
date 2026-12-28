"""Inline keyboards. Callback data stays below Telegram's 64-byte limit."""

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from app.bot.translations import LANGUAGE_NAMES, t
from app.database.models import ScanReport, UserPreferences

HISTORY_PAGE = 8


def _button(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=data)


def report_actions(language: str, scan_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                _button(t(language, "btn_pdf"), f"pdf:{scan_id}"),
                _button(t(language, "btn_json"), f"json:{scan_id}"),
            ],
            [_button(t(language, "btn_history"), "hist:0")],
        ]
    )


def cancel_scan(language: str, scan_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[_button(t(language, "btn_cancel"), f"cancel:{scan_id}")]])


def start(language: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[_button(name, f"lang:{code}") for code, name in LANGUAGE_NAMES.items()]]
    )


def history(
    language: str, rows: list[tuple[str, ScanReport]], offset: int, total: int
) -> InlineKeyboardMarkup:
    keyboard = [[_button(label, f"rep:{row.job.scan_id}")] for label, row in rows]
    navigation = []
    if offset > 0:
        navigation.append(
            _button(t(language, "btn_newer"), f"hist:{max(0, offset - HISTORY_PAGE)}")
        )
    if offset + HISTORY_PAGE < total:
        navigation.append(_button(t(language, "btn_older"), f"hist:{offset + HISTORY_PAGE}"))
    if navigation:
        keyboard.append(navigation)
    return InlineKeyboardMarkup(keyboard)


def settings(language: str, prefs: UserPreferences, provider: str) -> InlineKeyboardMarkup:
    detail = t(language, "detail_on" if prefs.detailed_reports else "detail_off")
    keyboard = [
        [
            _button(("✓ " if code == language else "") + name, f"lang:{code}")
            for code, name in LANGUAGE_NAMES.items()
        ],
        [_button(t(language, "settings_detail", value=detail), "set:detail")],
    ]
    if provider:
        state = t(language, "on" if prefs.reputation_opt_in else "off")
        keyboard.append(
            [_button(t(language, "settings_rep", provider=provider, value=state), "set:rep")]
        )
    return InlineKeyboardMarkup(keyboard)


def confirm(language: str, yes: str, yes_data: str, no: str, no_data: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[_button(t(language, yes), yes_data), _button(t(language, no), no_data)]]
    )


def privacy(language: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[_button(t(language, "btn_delete_data"), "del:ask")]])


def admin(language: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                _button(t(language, "btn_health"), "adm:health"),
                _button(t(language, "btn_stats"), "adm:stats"),
            ],
            [_button(t(language, "btn_update"), "adm:update")],
        ]
    )
