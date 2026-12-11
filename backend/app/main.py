from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.database import SessionLocal, init_db
from app.core.exceptions import AppError
from app.routers import admin, auth, chat, dashboard, findings, health, projects, providers, remediation, reports, scans, users, verification
from app.services.bootstrap import bootstrap_admin
from app.services.scan_pipeline import cleanup_expired_workspaces

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("securecodeai")

CLEANUP_INTERVAL_SECONDS = 30 * 60

def _cleanup_once() -> None:
    with SessionLocal() as db:
        removed = cleanup_expired_workspaces(db)
        if removed:
            logger.info("Removed %d expired scan workspace(s)", removed)

async def _cleanup_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(_cleanup_once)
        except Exception:
            logger.exception("Workspace cleanup failed")
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)

@asynccontextmanager
async def lifespan(_:FastAPI) -> AsyncIterator[None]:
    init_db()
    settings.workspaces_dir.mkdir(parents=True, exist_ok=True)
    with SessionLocal() as db:
        bootstrap_admin(db)
    task = asyncio.create_task(_cleanup_loop())
    try:
        yield
    finally:
        task.cancel()

def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Privacy-Preserving Hybrid Intelligence Framework for Advanced Software Vulnerability Detection and Security Analysis.",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,  # bearer tokens, no cookies
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith(settings.api_prefix):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(AppError)
    async def app_error_handler(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    @app.exception_handler(Exception)
    async def unhandled_handler(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error", exc_info=exc)
        return JSONResponse(status_code=500, content={"detail": "Internal Server Error."})

    for module in (
        health, auth, users, projects, scans, findings, dashboard,
        remediation, verification, reports, chat, providers, admin,
    ):
        app.include_router(module.router, prefix=settings.api_prefix)
    return app

app = create_app()