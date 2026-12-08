"""FastAPI application entrypoint for NetMapper."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.app.api import auth, devices, discovery, monitoring, reports, scans, topology
from backend.app.config import EXPORTS_DIR, FRONTEND_DIR, settings
from backend.app.core.logging import get_logger
from backend.app.database.migrations import init_db

logger = get_logger("netmapper.main")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database and required directories on startup."""
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    logger.info("NetMapper v%s initialized.", settings.APP_VERSION)
    yield
    logger.info("NetMapper shutting down.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Enterprise Network Discovery & Topology Intelligence Platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    """Attach baseline HTTP security headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


app.include_router(auth.router)
app.include_router(monitoring.router)
app.include_router(discovery.router)
app.include_router(devices.router)
app.include_router(scans.router)
app.include_router(topology.router)
app.include_router(reports.router)

assets_dir = FRONTEND_DIR / "assets"
if assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")


@app.get("/", include_in_schema=False)
def serve_frontend():
    """Serve the Dark Cyber Command Center SPA shell."""
    index_path = FRONTEND_DIR / "index.html"
    return FileResponse(str(index_path))
