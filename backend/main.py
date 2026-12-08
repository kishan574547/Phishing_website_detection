"""
FastAPI Backend Application Entrypoint.
Provides production-ready RESTful endpoints for URL threat analysis,
machine learning telemetry, audit logs, and continuous operational monitoring.
"""
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse
import time
import sys
from pathlib import Path

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.config import PROJECT_ROOT, FIGURES_DIR
from backend.routes.analyze_routes import router as analyze_router
from backend.routes.metrics_routes import router as metrics_router
from backend.routes.monitoring_routes import router as monitoring_router
from src.utils.logger import get_logger

logger = get_logger("fastapi_app")

app = FastAPI(
    title="ML-Based Phishing Website Detection API",
    description="Defensive Cybersecurity Countermeasure to Social Engineering and Credential Harvesting Attacks",
    version="1.0.0"
)

# Explicit, secure CORS configuration (restricted to local dev ports & UI dashboard)
ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://127.0.0.1:8000"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# Static file serving for diagnostic plots
if FIGURES_DIR.exists():
    app.mount("/reports/figures", StaticFiles(directory=str(FIGURES_DIR)), name="figures")

# Bounded in-memory sliding window rate limiting state
RATE_LIMIT_STORE: dict = {}
RATE_LIMIT_CAP: int = 60  # max 60 requests per minute per IP
MAX_TRACKED_IPS: int = 5000

@app.middleware("http")
async def rate_limit_and_timing_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()

    # Rate limiting on /api endpoints
    if request.url.path.startswith("/api/analyze") or request.url.path.startswith("/api/message-scan") or request.url.path.startswith("/api/qr-scan"):
        # Periodic memory cleanup if store grows large
        if len(RATE_LIMIT_STORE) > MAX_TRACKED_IPS:
            stale = [ip for ip, ts in RATE_LIMIT_STORE.items() if not ts or (now - ts[-1] >= 60)]
            for ip in stale:
                RATE_LIMIT_STORE.pop(ip, None)

        window = RATE_LIMIT_STORE.get(client_ip, [])
        # Retain timestamps from last 60 seconds
        recent = [t for t in window if now - t < 60]
        if len(recent) >= RATE_LIMIT_CAP:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Maximum 60 scans per minute allowed."}
            )
        recent.append(now)
        RATE_LIMIT_STORE[client_ip] = recent

    start_time = time.time()
    response = await call_next(request)
    process_time = time.time() - start_time
    response.headers["X-Process-Time"] = f"{process_time:.4f}s"
    return response

# Include modular route routers
app.include_router(analyze_router)
app.include_router(metrics_router)
app.include_router(monitoring_router)

# Guarded PhishShield Plus integration
try:
    from plus.config_plus import PLUS_ENABLED
    if PLUS_ENABLED:
        from plus.router import plus_router, register_plus_cors
        register_plus_cors(app)
        app.include_router(plus_router)
except Exception as e:
    logger.warning("PhishShield Plus not loaded: %s", e, exc_info=True)

from fastapi.responses import FileResponse

FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")

@app.get("/")
def root_endpoint(request: Request):
    accept = request.headers.get("accept", "")
    if "text/html" in accept and (FRONTEND_DIST / "index.html").exists():
        return FileResponse(str(FRONTEND_DIST / "index.html"))
    return {
        "project": "Machine Learning-Based Phishing Website Detection as a Countermeasure to Social Engineering Attacks",
        "status": "online",
        "ui_ready": (FRONTEND_DIST / "index.html").exists(),
        "api_docs": "/docs",
        "endpoints": [
            "POST /api/analyze",
            "POST /api/analyze/batch",
            "POST /api/analyze/upload-csv",
            "GET /api/metrics",
            "GET /api/sample-urls",
            "GET /api/history",
            "POST /api/feedback",
            "GET /api/monitoring"
        ]
    }

@app.get("/api/health")
def health_check():
    return {"status": "healthy", "service": "phishing-detector-api"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
