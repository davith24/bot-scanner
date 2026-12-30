"""Health and metrics API: ``python -m app.api.server``.

``/health/live`` and ``/health/ready`` are unauthenticated and reveal no
details. ``/metrics`` requires ``HEALTH_API_TOKEN``.
"""

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Annotated, Any

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response

from app import __version__
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, get_logger
from app.database.models import EngineStatusRow, utcnow
from app.database.repositories import operations
from app.database.session import Database

log = get_logger(__name__)
STALE_AFTER = timedelta(minutes=5)


def create_app(settings: Settings, database: Database | None = None) -> FastAPI:
    owned = database is None
    db = database or Database(settings.database_url.get_secret_value())

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        if owned:
            await db.close()

    app = FastAPI(
        title="Scanner health",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    def authorize(authorization: Annotated[str, Header()] = "") -> None:
        if settings.health_api_token is None:
            raise HTTPException(404)
        expected = f"Bearer {settings.health_api_token.get_secret_value()}"
        if not secrets.compare_digest(authorization.encode(), expected.encode()):
            raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})

    @app.exception_handler(Exception)
    async def unexpected(_request: Request, exc: Exception) -> Response:
        log.error("api_error", error=type(exc).__name__)
        return Response(status_code=500)

    @app.get("/health/live")
    async def live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready")
    async def ready(response: Response) -> dict[str, Any]:
        checks = {"database": False, "worker": False, "engines": False}
        try:
            async with db.session() as session:
                rows = {row.engine: row for row in await operations.load_health(session)}
            checks["database"] = True
            checks["worker"] = _fresh(rows.get("worker"))
            checks["engines"] = all(_fresh(rows.get(n)) for n in settings.required_engines)
        except Exception as exc:
            log.warning("readiness_check_failed", error=type(exc).__name__)
        ok = all(checks.values())
        response.status_code = 200 if ok else 503
        return {"status": "ok" if ok else "unavailable", "checks": checks}

    @app.get("/metrics", dependencies=[Depends(authorize)])
    async def metrics() -> dict[str, Any]:
        async with db.session() as session:
            stats = await operations.statistics(session)
            engines = await operations.load_health(session)
        now = utcnow()
        return {
            "version": __version__,
            "scans": stats.model_dump(),
            "engines": [
                {
                    "engine": row.engine,
                    "available": row.available,
                    "version": row.version,
                    "signature_version": row.signature_version,
                    "signature_age_days": (now - row.signature_date).days
                    if row.signature_date
                    else None,
                    "checked_seconds_ago": int((now - row.checked_at).total_seconds()),
                }
                for row in engines
            ],
        }

    return app


def _fresh(row: EngineStatusRow | None) -> bool:
    return row is not None and row.available and utcnow() - row.checked_at < STALE_AFTER


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    uvicorn.run(
        create_app(settings),
        host=settings.health_api_host,
        port=settings.health_api_port,
        log_config=None,
        access_log=False,
        server_header=False,
    )


if __name__ == "__main__":
    main()
