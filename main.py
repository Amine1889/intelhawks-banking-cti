"""
main.py — Threat Intelligence Platform entry point
====================================================
FastAPI application with:
  - PostgreSQL connection pool (asyncpg)
  - Redis client
  - APScheduler feed orchestration
  - All API routers
  - SSE real-time event stream (/api/v1/events)
"""

from __future__ import annotations

import logging
import os

import asyncpg
import redis.asyncio as aioredis
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from core.sse import sse_manager, event_generator

load_dotenv()

logging.basicConfig(
    level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Threat Intelligence Platform",
    description="TIP for Banking Sector SOC",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Shared state stored on app.state
# ---------------------------------------------------------------------------

app.state.db_pool: asyncpg.Pool | None = None
app.state.redis: aioredis.Redis | None = None
app.state.sse_manager = sse_manager   # accessible via request.app.state.sse_manager

# ---------------------------------------------------------------------------
# Startup / shutdown
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def startup() -> None:
    logger.info("TIP starting up…")

    # PostgreSQL
    db_dsn = os.getenv("DATABASE_URL", "postgresql://tip_user:tip_pass@localhost:5432/tip_db")
    try:
        app.state.db_pool = await asyncpg.create_pool(db_dsn, min_size=2, max_size=20)
        logger.info("PostgreSQL connected: %s", db_dsn.split("@")[-1])
    except Exception as exc:
        logger.error("PostgreSQL connection failed: %s", exc)

    # Redis
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
    try:
        app.state.redis = aioredis.from_url(redis_url, decode_responses=True)
        await app.state.redis.ping()
        logger.info("Redis connected: %s", redis_url)
    except Exception as exc:
        logger.error("Redis connection failed: %s", exc)

    # APScheduler
    try:
        from threat_landscape.scheduler import create_scheduler, bootstrap
        scheduler = create_scheduler()
        scheduler.start()
        app.state.scheduler = scheduler
        logger.info("Scheduler started with %d jobs", len(scheduler.get_jobs()))

        import asyncio
        asyncio.create_task(bootstrap())
    except Exception as exc:
        logger.warning("Scheduler failed to start (non-fatal): %s", exc)

    # ML models — loaded once at startup, shared via app.state
    app.state.clusterer  = None
    app.state.ioc_scorer = None
    try:
        from ml.correlation_clustering import AlertClusterer
        app.state.clusterer = AlertClusterer.load()
        logger.info("ML: AlertClusterer loaded")
    except Exception as exc:
        logger.warning("ML: AlertClusterer not loaded (%s) — cluster_id will be -1", exc)
    try:
        from ml.ioc_reputation import IOCReputationScorer
        app.state.ioc_scorer = IOCReputationScorer.load()
        logger.info("ML: IOCReputationScorer loaded")
    except Exception as exc:
        logger.warning("ML: IOCReputationScorer not loaded (%s)", exc)

    # AlertClassifier
    try:
        from ml.alert_classifier import alert_classifier
        alert_classifier.load()
        logger.info("AlertClassifier loaded — %s", alert_classifier.MODEL_NAME)
    except Exception as exc:
        logger.warning("AlertClassifier not loaded (%s)", exc)

    # Unified IOC Scorer (XGBoost + SHAP)
    try:
        from ml.unified_ioc_scorer import get_unified_scorer
        get_unified_scorer()   # warms the lazy singleton
        logger.info("ML: UnifiedIOCScorer loaded")
    except Exception as exc:
        logger.warning("ML: UnifiedIOCScorer not loaded (%s) — falling back to heuristic", exc)

    # Vuln RF model — load or bootstrap-train
    try:
        from intelligence.vuln_scoring_engine import _load_model, train_vuln_model
        if not _load_model():
            logger.info("Vuln RF model not found — training bootstrap model…")
            train_vuln_model()
        else:
            logger.info("Vuln RF scoring model loaded")
    except Exception as exc:
        logger.warning("Vuln RF model init failed (non-fatal): %s", exc)

    logger.info("TIP startup complete")


@app.on_event("shutdown")
async def shutdown() -> None:
    if app.state.db_pool:
        await app.state.db_pool.close()
    if app.state.redis:
        await app.state.redis.aclose()
    scheduler = getattr(app.state, "scheduler", None)
    if scheduler and scheduler.running:
        scheduler.shutdown(wait=False)
    logger.info("TIP shutdown complete")

# Ajoutez ceci avant les routes SSE
@app.get("/api/v1/debug/routes", tags=["debug"])
async def list_all_routes():
    """Liste toutes les routes enregistrées"""
    routes = []
    for route in app.routes:
        routes.append({
            "path": route.path,
            "methods": list(route.methods) if hasattr(route, 'methods') else [],
            "name": getattr(route, 'name', None)
        })
    return {"routes": routes}


# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

from api.landscape_routes  import router as landscape_router
from api.wazuh_routes      import router as wazuh_router
from api.incident_routes   import router as incident_router
from api.dashboard_routes  import router as dashboard_router
from api.feed_routes       import router as feed_router
from api.ml_routes         import router as ml_router
from api.ioc_routes        import router as ioc_router
from api.campaign_routes   import router as campaign_router
from api.kpi_routes        import router as kpi_router
from api.cti_routes        import router as cti_router

app.include_router(landscape_router)
app.include_router(wazuh_router)
app.include_router(incident_router)
app.include_router(dashboard_router)
app.include_router(feed_router)
app.include_router(ml_router)
app.include_router(ioc_router)
app.include_router(campaign_router)
app.include_router(kpi_router)
app.include_router(cti_router)

# ---------------------------------------------------------------------------
# SSE — real-time dashboard updates (Server-Sent Events)
# ---------------------------------------------------------------------------

@app.get("/api/v1/events", tags=["events"])
async def sse_endpoint(request: Request) -> StreamingResponse:
    """
    SSE stream — clients connect once and receive all platform events.
    A comment ping is sent every 15 s to keep the connection alive.
    """
    q = sse_manager.add_client()

    async def stream():
        try:
            async for chunk in event_generator(q):
                if await request.is_disconnected():
                    break
                yield chunk
        finally:
            sse_manager.remove_client(q)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
            "Access-Control-Allow-Origin": "*",
        },
    )


@app.get("/api/v1/events/status", tags=["events"])
async def sse_status() -> dict:
    return {"connected_clients": sse_manager.client_count, "status": "ok"}


# ---------------------------------------------------------------------------
# Core endpoints
# ---------------------------------------------------------------------------

@app.get("/health", tags=["system"])
async def health() -> dict:
    db_ok    = app.state.db_pool is not None
    redis_ok = app.state.redis is not None
    try:
        if app.state.redis:
            await app.state.redis.ping()
    except Exception:
        redis_ok = False
    return {
        "status": "ok",
        "service": "TIP",
        "db": "connected" if db_ok else "unavailable",
        "redis": "connected" if redis_ok else "unavailable",
        "sse_clients": sse_manager.client_count,
    }


@app.get("/", tags=["system"])
async def root() -> dict:
    return {"service": "Threat Intelligence Platform", "docs": "/docs"}


