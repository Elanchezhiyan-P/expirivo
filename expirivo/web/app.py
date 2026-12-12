"""Application factory: wires configuration, database, scheduler and routes together."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session, sessionmaker

from .. import __version__
from ..config import Config
from ..oidc import OidcConfig, Provider
from ..scheduler import Scheduler
from ..secretbox import Box
from ..security import Limiter, PasswordHasher
from . import api, extra, oidc_routes, ui
from .core import AppError, Gate, RedirectTo, SecurityMiddleware, error_response, redirect

log = logging.getLogger("expirivo.web")

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class CachedStatic(StaticFiles):
    async def get_response(self, path, scope):  # noqa: ANN001, ANN201
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "public, max-age=3600"
        return resp


def create_app(
    cfg: Config,
    factory: sessionmaker[Session],
    box: Box,
    *,
    hasher: PasswordHasher | None = None,
    scheduler: Scheduler | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    app = FastAPI(title="Expirivo", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    st = app.state
    st.cfg, st.factory, st.box = cfg, factory, box
    st.hasher = hasher or PasswordHasher()
    st.scheduler = scheduler
    st.clock = clock or (lambda: datetime.now(UTC))
    st.gate = Gate()
    st.limiter = Limiter(5, 15 * 60)
    st.oidc_limiter = Limiter(30, 60)
    st.api_limiter = Limiter(20, 60)
    st.oidc = None
    st.oidc_auto_create = cfg.oidc_auto_create
    if cfg.oidc_issuer:
        ocfg = OidcConfig(
            cfg.oidc_issuer,
            cfg.oidc_client_id,
            cfg.oidc_client_secret,
            f"{cfg.base_url}/auth/oidc/callback",
            cfg.oidc_name,
        )
        ocfg.validate()
        st.oidc = Provider(ocfg)

    app.add_middleware(SecurityMiddleware)

    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError):  # noqa: ANN202
        return error_response(request, exc.status, exc.heading, exc.message)

    @app.exception_handler(RedirectTo)
    async def _redirect(request: Request, exc: RedirectTo):  # noqa: ANN202
        return redirect(request, exc.url)

    @app.exception_handler(api.ApiError)
    async def _api_error(request: Request, exc: api.ApiError):  # noqa: ANN202
        return api.api_error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):  # noqa: ANN202
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "invalid request"}, status_code=400)
        return error_response(request, 400, "Bad request", "The request could not be understood.")

    @app.exception_handler(404)
    async def _not_found(request: Request, exc):  # noqa: ANN001, ANN202
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "unknown endpoint"}, status_code=404)
        return error_response(request, 404, "Page not found", "That page does not exist.")

    @app.exception_handler(405)
    async def _method(request: Request, exc):  # noqa: ANN001, ANN202
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "method not allowed"}, status_code=405)
        return error_response(request, 405, "Method not allowed", "That action is not available here.")

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception):  # noqa: ANN202
        log.exception("unhandled error path=%s", request.url.path)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "internal error"}, status_code=500)
        return error_response(request, 500, "Something went wrong", "An unexpected error occurred. It has been logged.")

    app.mount("/static", CachedStatic(directory=STATIC_DIR), name="static")
    app.include_router(api.router)
    app.include_router(oidc_routes.router)
    app.include_router(extra.router)
    app.include_router(ui.router)
    return app


__all__ = ["Response", "create_app"]
