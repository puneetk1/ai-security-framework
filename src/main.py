"""
AI Security Framework — Main Application Entry Point
FastAPI app that orchestrates:
  - AI service discovery (background scheduler)
  - DLP inspection middleware
  - IAM analysis
  - SIEM/SOAR event routing
  - Alert delivery
  - REST API for management dashboard
"""
import asyncio
import logging
import signal
import sys
from contextlib import asynccontextmanager

import uvicorn
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

from src.api import routes
from src.config import settings
from src.dlp.engine import DLPEngine
from src.models import init_db, get_db, AsyncSessionLocal
from src.notifications.alerts import AlertManager
from src.proxy.middleware import AIProxyMiddleware
from src.siem.connectors import SIEMRouter

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# ─── Prometheus Metrics ───────────────────────────────────────────────────────
REQUEST_COUNT = Counter("aisec_requests_total", "Total requests processed", ["method", "path", "status"])
REQUEST_LATENCY = Histogram("aisec_request_latency_seconds", "Request latency")
DLP_VIOLATIONS = Counter("aisec_dlp_violations_total", "Total DLP violations", ["severity", "category"])
BLOCKED_REQUESTS = Counter("aisec_blocked_requests_total", "Total blocked AI requests")

# ─── Global Singletons ────────────────────────────────────────────────────────
dlp_engine: DLPEngine
siem_router: SIEMRouter
alert_manager: AlertManager
proxy_middleware: AIProxyMiddleware
scheduler: AsyncIOScheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize and tear down all framework components."""
    global dlp_engine, siem_router, alert_manager, proxy_middleware, scheduler

    logger.info("=" * 60)
    logger.info(f"  {settings.app_name} v{settings.app_version}")
    logger.info(f"  Environment: {settings.environment}")
    logger.info("=" * 60)

    # Initialize database
    await init_db()
    logger.info("Database initialized")

    # Initialize core components
    dlp_engine = DLPEngine()
    siem_router = SIEMRouter()
    alert_manager = AlertManager()
    proxy_middleware = AIProxyMiddleware(dlp_engine, siem_router, alert_manager)
    logger.info(f"DLP engine loaded ({dlp_engine.get_rule_count()} rules)")

    # Inject into route handlers
    routes._dlp_engine = dlp_engine
    routes._siem_router = siem_router
    routes._alert_manager = alert_manager

    # Start background schedulers
    scheduler = AsyncIOScheduler()

    # Periodic AI service discovery
    if settings.scan_interval_seconds > 0:
        scheduler.add_job(
            _run_discovery_scan,
            trigger=IntervalTrigger(seconds=settings.scan_interval_seconds),
            id="discovery_scan",
            replace_existing=True,
        )
        logger.info(f"Discovery scan scheduled every {settings.scan_interval_seconds}s")

    # Periodic IAM analysis
    if settings.iam_scan_enabled:
        scheduler.add_job(
            _run_iam_scan,
            trigger=IntervalTrigger(seconds=settings.iam_scan_interval_seconds),
            id="iam_scan",
            replace_existing=True,
        )
        logger.info(f"IAM scan scheduled every {settings.iam_scan_interval_seconds}s")

    scheduler.start()
    logger.info("Background schedulers started")

    # Run initial scans at startup
    asyncio.create_task(_run_discovery_scan())
    asyncio.create_task(_run_iam_scan())

    yield  # Application runs here

    # Shutdown
    logger.info("Shutting down AI Security Framework...")
    scheduler.shutdown(wait=False)


async def _run_discovery_scan():
    """Background task: run AI service discovery scan."""
    try:
        async with AsyncSessionLocal() as db:
            from src.discovery.scanner import AIServiceScanner
            scanner = AIServiceScanner(db)
            result = await scanner.run_full_scan()
            await siem_router.emit_discovery(result.services)

            # Alert on new unapproved high-risk services
            for svc in result.services:
                if svc.get("risk_level") in ("high", "critical"):
                    await alert_manager.alert_new_ai_service_discovered(svc)
    except Exception as e:
        logger.error(f"Discovery scan failed: {e}", exc_info=True)


async def _run_iam_scan():
    """Background task: run IAM over-permission analysis."""
    try:
        async with AsyncSessionLocal() as db:
            from src.identity.analyzer import IAMAnalyzer
            from src.models import IAMFindingDB

            analyzer = IAMAnalyzer()
            findings = await analyzer.run_full_analysis()

            for finding in findings:
                row = IAMFindingDB(
                    id=finding.finding_id,
                    cloud_provider=finding.cloud_provider,
                    identity_type=finding.identity_type,
                    identity_name=finding.identity_name,
                    resource_name=finding.resource_name,
                    permission=finding.permission,
                    risk_level=finding.risk_level.value,
                    risk_score=finding.risk_score,
                    risk_reason=finding.risk_reason,
                    remediation_steps=str(finding.remediation_steps),
                    remediation_cli=finding.remediation_cli,
                    remediation_terraform=finding.remediation_terraform,
                )
                db.add(row)
                await siem_router.emit_iam_finding(finding)
                if finding.risk_level.value in ("high", "critical"):
                    await alert_manager.alert_iam_finding(finding)

            await db.commit()
            logger.info(f"IAM scan complete: {len(findings)} findings persisted")
    except Exception as e:
        logger.error(f"IAM scan failed: {e}", exc_info=True)


# ─── FastAPI Application ──────────────────────────────────────────────────────

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Enterprise AI Security Framework — Discovery, DLP, IAM, SIEM integration",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1000)

app.include_router(routes.router, prefix="/api/v1", tags=["API"])


@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    """Collect request metrics for Prometheus."""
    import time
    start = time.monotonic()
    response = await call_next(request)
    latency = time.monotonic() - start
    REQUEST_COUNT.labels(
        method=request.method,
        path=request.url.path,
        status=response.status_code,
    ).inc()
    REQUEST_LATENCY.observe(latency)
    return response


@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint."""
    if not settings.prometheus_enabled:
        return Response(status_code=404)
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/v1/chat/completions")
@app.post("/v1/completions")
@app.post("/v1/embeddings")
async def ai_proxy(request: Request):
    """
    AI API Proxy endpoint.
    All AI requests are routed here, inspected by DLP, then forwarded to LiteLLM.
    """
    result = await proxy_middleware.process_request(request)
    return result


if __name__ == "__main__":
    uvicorn.run(
        "src.main:app",
        host=settings.api_host,
        port=settings.api_port,
        workers=settings.api_workers,
        log_level="debug" if settings.debug else "info",
        access_log=True,
    )
