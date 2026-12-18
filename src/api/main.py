"""
FastAPI application entry point for the Vuln-Agent dashboard.

Start with:
    uvicorn src.api.main:app --port 8000 --reload
"""

import asyncio
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .routes import router
from .sse import sse_manager

# Load .env from project root
_env_file = Path(__file__).resolve().parent.parent.parent / ".env"
if _env_file.exists():
    for _line in _env_file.read_text().splitlines():
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip())

app = FastAPI(title="Vuln-Agent Dashboard API", version="2.0.0")

# ── CORS — allow the Vite dev server (and any local origin) ───────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Include API routes ────────────────────────────────────────────────
app.include_router(router)

# ── Capture the running event loop so the SSE manager can broadcast ───
@app.on_event("startup")
async def _startup():
    sse_manager.set_loop(asyncio.get_running_loop())


# ── Serve the React production build (if it exists) ───────────────────
_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _dist.exists():
    from fastapi.responses import FileResponse
    from fastapi import Request

    app.mount("/assets", StaticFiles(directory=str(_dist / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(request: Request, full_path: str):
        """Serve the React SPA for all non-API routes."""
        return FileResponse(str(_dist / "index.html"))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("src.api.main:app", host="127.0.0.1", port=8000, reload=True)
