"""Administrator commands."""

import os
from collections.abc import Awaitable, Callable, Coroutine
from functools import wraps
from html import escape
from typing import Any

import psutil
from telegram import Update

from app.bot import keyboards
from app.bot.context import Context, language, services, user_id_of
from app.bot.handlers.common import respond
from app.bot.translations import t
from app.core.logging import get_logger
from app.core.security import Access, is_admin
from app.database.models import utcnow
from app.database.repositories import operations, users

log = get_logger(__name__)
Handler = Callable[[Update, Context], Awaitable[None]]


def admin_only(handler: Handler) -> Callable[[Update, Context], Coroutine[Any, Any, None]]:
    @wraps(handler)
    async def wrapper(update: Update, context: Context) -> None:
        user_id = user_id_of(update)
        deps = services(context)
        if not is_admin(deps.settings, user_id):
            async with deps.database.session() as session:
                users.audit(session, user_id, handler.__name__, outcome="denied")
            await respond(update, t(language(context), "admin_only"))
            return
        await handler(update, context)

    return wrapper


@admin_only
async def admin(update: Update, context: Context) -> None:
    lang, deps = language(context), services(context)
    if context.args:
        await _change_access(update, context, list(context.args))
        return
    async with deps.database.session() as session:
        stats = await operations.statistics(session)
        engines = [r for r in await operations.load_health(session) if r.engine != "worker"]
    clamav = next((row for row in engines if row.engine == "clamav"), None)
    signatures = t(lang, "r_unknown")
    if clamav and clamav.signature_version:
        date = f" ({clamav.signature_date:%Y-%m-%d})" if clamav.signature_date else ""
        signatures = clamav.signature_version + date
    body = t(
        lang,
        "admin_body",
        queued=stats.queued,
        running=stats.running,
        last_day=stats.last_day,
        failed=stats.failed_last_day,
        available=sum(row.available for row in engines),
        engines=len(engines),
        signatures=signatures,
    )
    await respond(update, f"{t(lang, 'admin_title')}\n\n{body}", keyboards.admin(lang))


async def _change_access(update: Update, context: Context, args: list[str]) -> None:
    lang, deps = language(context), services(context)
    actions = {"allow": Access.ALLOWED, "block": Access.BLOCKED, "reset": Access.DEFAULT}
    if (
        len(args) != 2
        or args[0] not in actions
        or not (args[1].isascii() and args[1].isdigit())
        or not 0 < int(args[1]) < 2**52
    ):
        await respond(update, t(lang, "admin_usage"))
        return
    target, access = int(args[1]), actions[args[0]]
    if is_admin(deps.settings, target):
        await respond(update, t(lang, "admin_not_self"))
        return
    async with deps.database.session() as session:
        await users.set_access(session, target, access)
        users.audit(session, user_id_of(update), f"access_{access.value}", target=str(target))
    log.info("access_changed", access=access.value)
    text = t(lang, "admin_done", user_id=target, access=t(lang, f"access_{access.value}"))
    await respond(update, text)


@admin_only
async def health(update: Update, context: Context) -> None:
    lang = language(context)
    async with services(context).database.session() as session:
        rows = await operations.load_health(session)
    if not rows:
        await respond(update, t(lang, "health_none"))
        return
    lines = [t(lang, "health_title"), ""]
    worker = next((row for row in rows if row.engine == "worker"), None)
    age = int((utcnow() - worker.checked_at).total_seconds() // 60) if worker else 0
    if age >= 3:
        lines += [t(lang, "health_stale", minutes=age), ""]
    for row in rows:
        lines.append(f"{'✅' if row.available else '❌'} {t(lang, f'engine_{row.engine}')}")
        parts = [row.version]
        if row.signature_version:
            date = f" ({row.signature_date:%Y-%m-%d})" if row.signature_date else ""
            parts.append(f"{t(lang, 'r_signatures')}: {row.signature_version}{date}")
        parts.append(row.detail)
        lines += [f"    {escape(part)}" for part in parts if part]
    await respond(update, "\n".join(lines))


@admin_only
async def stats(update: Update, context: Context) -> None:
    lang, deps = language(context), services(context)
    async with deps.database.session() as session:
        data = await operations.statistics(session)
    lines = [
        t(lang, "stats_title"),
        t(
            lang,
            "stats_body",
            users=data.users,
            last_day=data.last_day,
            last_week=data.last_week,
            failed=data.failed_last_day,
            reused=data.reused_last_week,
            queued=data.queued,
            oldest=data.oldest_queued_seconds,
            running=data.running,
            average=f"{data.average_ms / 1000:.1f}",
            slowest=f"{data.slowest_ms / 1000:.1f}",
        ),
    ]
    if data.verdicts:
        lines += ["", t(lang, "stats_verdicts")]
        lines += [f"{t(lang, f'verdict_{k}')}: {v}" for k, v in sorted(data.verdicts.items())]
    if data.engine_failures:
        lines += ["", t(lang, "stats_failures")]
        lines += [f"{t(lang, f'engine_{k}')}: {v}" for k, v in data.engine_failures.items()]
    lines += [
        "",
        t(
            lang,
            "stats_resources",
            memory=psutil.Process().memory_info().rss // (1024 * 1024),
            load=f"{os.getloadavg()[0]:.2f}",
            disk=deps.quarantine.free_bytes() // (1024 * 1024),
        ),
    ]
    await respond(update, "\n".join(lines))


@admin_only
async def update_signatures(update: Update, context: Context) -> None:
    lang, user_id = language(context), user_id_of(update)
    chat = update.effective_chat
    async with services(context).database.session() as session:
        request = await operations.request_update(session, user_id, chat.id if chat else user_id)
        if request is not None:
            users.audit(session, user_id, "signature_update")
    await respond(update, t(lang, "update_started" if request else "update_pending"))


async def admin_button(update: Update, context: Context, argument: str) -> None:
    handler = {"health": health, "stats": stats, "update": update_signatures}.get(argument)
    if handler is not None:
        await handler(update, context)
