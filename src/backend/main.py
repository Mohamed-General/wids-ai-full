"""FastAPI application factory.

Run locally:

    .\\.venv\\Scripts\\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.api.routes import router
from backend.control import router as control_router
from backend.database.db import build_engine, init_db, session_factory
from config.logging_setup import setup_logging
from config.settings import get_settings


def create_app(db_url: str | None = None) -> FastAPI:
    settings = get_settings()
    setup_logging()
    url = db_url or settings.sqlite_url
    engine = build_engine(url)
    factory = session_factory(engine)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if url.startswith("sqlite:///") and ":memory:" not in url:
            Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
        init_db(engine)
        yield
        engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=settings.model_version,
        description="Passive Wi-Fi IDS API: alerts, analyst reports and stats.",
        lifespan=lifespan,
    )
    app.state.db_url = url
    app.state.session_factory = factory

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-WIDS-Token"],
    )
    app.include_router(router)
    app.include_router(control_router)

    dashboard = Path(__file__).resolve().parents[2] / "dashboard"
    if (dashboard / "index.html").is_file():
        app.mount("/", StaticFiles(directory=dashboard, html=True), name="dashboard")
    return app


app = create_app()
