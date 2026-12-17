"""FastAPI application factory."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from securecheck_scanner import __version__ as SCANNER_VERSION

from .api.router import api_router
from .api.v1.health import router as health_router
from .core.config import Settings, get_settings
from .core.errors import ApiError
from .core.ratelimit import RateLimiter
from .db.session import dispose_engines, get_async_sessionmaker
from .services.bootstrap import bootstrap_admin, seed_rbac, validate_startup_config
from .services.rules_sync import sync_rules

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("securecheck")

_STATUS_CODES = {400: "bad_request", 401: "unauthenticated", 403: "forbidden", 404: "not_found",
                 405: "method_not_allowed", 409: "conflict", 413: "payload_too_large", 415: "unsupported_media_type",
                 422: "validation_error", 429: "rate_limited", 500: "internal_error"}


async def _startup(settings: Settings) -> None:
    warnings = await validate_startup_config(settings)
    for w in warnings:
        log.warning("startup warning: %s", w)
    Path(settings.reports_dir).mkdir(parents=True, exist_ok=True)
    maker = get_async_sessionmaker(settings)
    async with maker() as db:
        await seed_rbac(db)
        stats = await sync_rules(db)
        log.info("ruleset synced: %s", {k: v for k, v in stats.items() if k != "ruleset_hash"})
        await bootstrap_admin(db, settings)
        await db.commit()
    # Mark stale running jobs as interrupted (idempotent; the worker does the same on startup).
    try:
        from .worker.tasks import recover_stale_jobs

        count = await asyncio.to_thread(recover_stale_jobs, settings)
        if count:
            log.warning("marked %d stale audit job(s) as interrupted", count)
    except Exception as exc:  # pragma: no cover - depends on live DB timing
        log.warning("stale job recovery skipped: %s", type(exc).__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    explicit_settings = settings is not None
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await _startup(settings)
        yield
        await app.state.limiter.close()
        await dispose_engines()

    app = FastAPI(title="SecureCheck API", version=SCANNER_VERSION, lifespan=lifespan,
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    app.state.settings = settings
    app.state.limiter = RateLimiter(settings.redis_url, settings.rate_limit_enabled)
    if explicit_settings:
        # make route dependencies (SettingsDep -> get_settings) honour the injected settings
        app.dependency_overrides[get_settings] = lambda: settings

    # ---- middleware ------------------------------------------------------
    class SecurityHeaders(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            response = await call_next(request)
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            if request.url.path.startswith("/api/"):
                response.headers.setdefault("Cache-Control", "no-store")
            if settings.cookie_secure:
                response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            return response

    class RateLimitMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            if (settings.rate_limit_enabled and request.method != "OPTIONS"
                    and request.url.path.startswith("/api/v1")):
                from .api.deps import client_ip

                ip = client_ip(request, settings)
                allowed, retry = await app.state.limiter.hit(f"api:{ip}", settings.api_max_requests,
                                                              settings.api_window_seconds)
                if not allowed:
                    return JSONResponse({"error": {"code": "rate_limited", "message": "rate limit exceeded"}},
                                        status_code=429, headers={"Retry-After": str(retry)})
            return await call_next(request)

    app.add_middleware(SecurityHeaders)
    app.add_middleware(RateLimitMiddleware)
    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
                           allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
                           allow_headers=["Content-Type", "X-CSRF-Token"])

    # ---- exception handlers ---------------------------------------------
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return JSONResponse(exc.to_body(), status_code=exc.status_code, headers=exc.headers or None)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        details = [{"loc": [str(x) for x in e.get("loc", ())], "msg": e.get("msg", ""), "type": e.get("type", "")}
                   for e in exc.errors()]  # deliberately no input values (may contain passwords/keys)
        return JSONResponse({"error": {"code": "validation_error", "message": "request validation failed",
                                       "details": details}}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = _STATUS_CODES.get(exc.status_code, "http_error")
        return JSONResponse({"error": {"code": code, "message": str(exc.detail)}}, status_code=exc.status_code,
                            headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse({"error": {"code": "internal_error", "message": "internal server error"}},
                            status_code=500)

    # ---- routes ----------------------------------------------------------
    app.include_router(health_router)
    app.include_router(api_router)
    for method in ("POST", "PUT", "PATCH"):
        # Explicitly document that there are no remediation/command endpoints.
        pass
    return app


app = create_app()
