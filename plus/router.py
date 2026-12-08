"""
Main FastAPI router for PhishShield Plus (/api/plus/*).
Provides health status, extension-safe CORS middleware, and Phase 1-6 sub-routers.
"""
import re
from fastapi import APIRouter, FastAPI
from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from plus.config_plus import (
    PLUS_ENABLED,
    PLUS_EXTRA_CORS_ORIGINS,
    PLUS_EXTENSION_ORIGIN_REGEX,
    PLUS_OFFLINE_MODE,
)
from plus.db_plus import init_plus_db
from plus.routes.url_explainer_routes import router as url_explainer_router
from plus.routes.smishing_routes import router as smishing_router
from plus.routes.email_routes import router as email_router
from plus.routes.trainer_sim_routes import router as trainer_sim_router
from plus.routes.insights_routes import router as insights_router
from plus.routes.report_routes import router as report_router

plus_router = APIRouter(prefix="/api/plus", tags=["PhishShield Plus"])
plus_router.include_router(url_explainer_router)
plus_router.include_router(smishing_router)
plus_router.include_router(email_router)
plus_router.include_router(trainer_sim_router)
plus_router.include_router(insights_router)
plus_router.include_router(report_router)
_EXT_ORIGIN_RE = re.compile(PLUS_EXTENSION_ORIGIN_REGEX)


class ExtensionCORSMiddleware:
    """
    Isolated ASGI middleware handling chrome-extension:// and PLUS_CORS_ORIGINS
    requests while passing all web origins straight through to backend/main.py CORS.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    @staticmethod
    def _is_plus_origin(origin: str) -> bool:
        if not origin:
            return False
        return bool(_EXT_ORIGIN_RE.match(origin) or origin in PLUS_EXTRA_CORS_ORIGINS)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        origin_bytes = headers.get(b"origin", b"")
        origin = origin_bytes.decode("latin-1") if origin_bytes else ""

        if not self._is_plus_origin(origin):
            await self.app(scope, receive, send)
            return

        if scope.get("method") == "OPTIONS" and b"access-control-request-method" in headers:
            resp = PlainTextResponse(
                "OK",
                status_code=200,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    "Access-Control-Allow-Headers": "*",
                    "Access-Control-Max-Age": "600",
                    "Vary": "Origin",
                },
            )
            await resp(scope, receive, send)
            return

        async def send_with_cors(message: Message) -> None:
            if message["type"] == "http.response.start":
                resp_headers = MutableHeaders(scope=message)
                resp_headers["Access-Control-Allow-Origin"] = origin
                resp_headers["Vary"] = "Origin"
            await send(message)

        await self.app(scope, receive, send_with_cors)


@plus_router.get("/health")
def plus_health():
    """Health check endpoint for PhishShield Plus extensions."""
    init_plus_db()
    return {
        "status": "healthy",
        "module": "phishshield-plus",
        "enabled": PLUS_ENABLED,
        "offline_mode": PLUS_OFFLINE_MODE,
    }


def register_plus_cors(app: FastAPI) -> None:
    """Attach ExtensionCORSMiddleware when PLUS_ENABLED is True."""
    if PLUS_ENABLED:
        app.add_middleware(ExtensionCORSMiddleware)
