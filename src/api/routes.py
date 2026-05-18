"""
REST API Routes — Management Console & AI Security Dashboard
"""
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.discovery.scanner import AIServiceScanner
from src.dlp.engine import DLPEngine
from src.identity.analyzer import IAMAnalyzer
from src.models import (AIService, AIServiceDB, DLPEventDB, IAMFindingDB,
                        ProxyRequestDB, DashboardStats, get_db)
from src.notifications.alerts import AlertManager
from src.siem.connectors import SIEMRouter

logger = logging.getLogger(__name__)

router = APIRouter()

# Singleton instances (injected at startup)
_dlp_engine: Optional[DLPEngine] = None
_siem_router: Optional[SIEMRouter] = None
_alert_manager: Optional[AlertManager] = None


def get_dlp() -> DLPEngine:
    return _dlp_engine

def get_siem() -> SIEMRouter:
    return _siem_router

def get_alerts() -> AlertManager:
    return _alert_manager


# ─── Health & Info ────────────────────────────────────────────────────────────

@router.get("/health")
async def health():
    return {
        "status": "healthy",
        "version": settings.app_version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/info")
async def info():
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "features": {
            "dlp": settings.dlp_enabled,
            "k8s_discovery": settings.k8s_enabled,
            "aws_discovery": settings.aws_enabled,
            "azure_discovery": settings.azure_enabled,
            "gcp_discovery": settings.gcp_enabled,
            "iam_scanning": settings.iam_scan_enabled,
            "siem_type": settings.siem_type,
            "soar_enabled": settings.soar_enabled,
            "presidio": settings.presidio_enabled,
        },
    }


# ─── Dashboard ────────────────────────────────────────────────────────────────

@router.get("/dashboard", response_model=DashboardStats)
async def dashboard(db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)

    total_services = await db.scalar(select(func.count()).select_from(AIServiceDB).where(AIServiceDB.is_active == True))
    approved = await db.scalar(select(func.count()).select_from(AIServiceDB).where(AIServiceDB.is_approved == True, AIServiceDB.is_active == True))
    high_risk = await db.scalar(select(func.count()).select_from(AIServiceDB).where(AIServiceDB.risk_level.in_(["high", "critical"]), AIServiceDB.is_active == True))

    dlp_24h = await db.scalar(select(func.count()).select_from(DLPEventDB).where(DLPEventDB.created_at >= day_ago))
    blocked_24h = await db.scalar(select(func.count()).select_from(DLPEventDB).where(DLPEventDB.blocked == True, DLPEventDB.created_at >= day_ago))

    iam_open = await db.scalar(select(func.count()).select_from(IAMFindingDB).where(IAMFindingDB.resolved == False))
    iam_critical = await db.scalar(select(func.count()).select_from(IAMFindingDB).where(IAMFindingDB.risk_level == "critical", IAMFindingDB.resolved == False))

    proxy_24h = await db.scalar(select(func.count()).select_from(ProxyRequestDB).where(ProxyRequestDB.created_at >= day_ago))

    # Top models
    top_models_result = await db.execute(
        select(ProxyRequestDB.model, func.count().label("count"))
        .where(ProxyRequestDB.created_at >= day_ago)
        .group_by(ProxyRequestDB.model)
        .order_by(func.count().desc())
        .limit(5)
    )
    top_models = [{"model": row.model, "count": row.count} for row in top_models_result]

    # Risk breakdown
    risk_result = await db.execute(
        select(AIServiceDB.risk_level, func.count().label("count"))
        .where(AIServiceDB.is_active == True)
        .group_by(AIServiceDB.risk_level)
    )
    risk_breakdown = {row.risk_level: row.count for row in risk_result}

    return DashboardStats(
        total_ai_services=total_services or 0,
        approved_services=approved or 0,
        unapproved_services=(total_services or 0) - (approved or 0),
        high_risk_services=high_risk or 0,
        total_dlp_events_24h=dlp_24h or 0,
        blocked_requests_24h=blocked_24h or 0,
        iam_findings_open=iam_open or 0,
        critical_iam_findings=iam_critical or 0,
        total_proxy_requests_24h=proxy_24h or 0,
        top_models=top_models,
        risk_breakdown=risk_breakdown,
    )


# ─── AI Service Inventory ─────────────────────────────────────────────────────

@router.get("/services", response_model=List[AIService])
async def list_services(
    risk_level: Optional[str] = Query(None),
    provider: Optional[str] = Query(None),
    approved: Optional[bool] = Query(None),
    limit: int = Query(100, le=500),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
):
    q = select(AIServiceDB).where(AIServiceDB.is_active == True)
    if risk_level:
        q = q.where(AIServiceDB.risk_level == risk_level)
    if provider:
        q = q.where(AIServiceDB.provider == provider)
    if approved is not None:
        q = q.where(AIServiceDB.is_approved == approved)
    q = q.order_by(AIServiceDB.discovered_at.desc()).limit(limit).offset(offset)

    result = await db.execute(q)
    return [AIService.model_validate(row) for row in result.scalars()]


@router.post("/services/scan")
async def trigger_scan(
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    siem: SIEMRouter = Depends(get_siem),
    alerts: AlertManager = Depends(get_alerts),
):
    """Trigger an asynchronous full AI service discovery scan."""
    async def run_scan():
        scanner = AIServiceScanner(db)
        result = await scanner.run_full_scan()
        await siem.emit_discovery(result.services)

        # Alert on new high-risk services
        for svc in result.services:
            if svc.get("risk_level") in ("high", "critical") and not svc.get("is_approved"):
                await alerts.alert_new_ai_service_discovered(svc)

    background_tasks.add_task(run_scan)
    return {"message": "Scan started", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.patch("/services/{service_id}/approve")
async def approve_service(service_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        update(AIServiceDB).where(AIServiceDB.id == service_id).values(is_approved=True)
    )
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Service not found")
    await db.commit()
    return {"message": "Service approved"}


@router.patch("/services/{service_id}/notes")
async def update_service_notes(
    service_id: str, body: Dict[str, str], db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        update(AIServiceDB).where(AIServiceDB.id == service_id).values(notes=body.get("notes", ""))
    )
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Service not found")
    await db.commit()
    return {"message": "Notes updated"}


# ─── DLP Events ───────────────────────────────────────────────────────────────

@router.get("/dlp/events")
async def list_dlp_events(
    blocked_only: bool = Query(False),
    hours: int = Query(24, le=168),
    limit: int = Query(100, le=500),
    db: AsyncSession = Depends(get_db),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    q = select(DLPEventDB).where(DLPEventDB.created_at >= since)
    if blocked_only:
        q = q.where(DLPEventDB.blocked == True)
    q = q.order_by(DLPEventDB.created_at.desc()).limit(limit)

    result = await db.execute(q)
    rows = result.scalars().all()
    return [
        {
            "id": r.id,
            "request_id": r.request_id,
            "user_id": r.user_id,
            "model": r.model,
            "action_taken": r.action_taken,
            "blocked": r.blocked,
            "risk_score": r.risk_score,
            "violation_count": r.violation_count,
            "direction": r.direction,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/dlp/test")
async def test_dlp(
    body: Dict[str, str],
    dlp: DLPEngine = Depends(get_dlp),
):
    """Test DLP engine against a sample text. For admin/testing use only."""
    text = body.get("text", "")
    if not text:
        raise HTTPException(status_code=400, detail="text field required")

    result = await dlp.inspect(text)
    return {
        "action": result.action.value,
        "blocked": result.blocked,
        "risk_score": result.risk_score,
        "violation_count": len(result.violations),
        "violations": [
            {
                "rule_id": v.rule_id,
                "rule_name": v.rule_name,
                "category": v.category,
                "severity": v.severity.value,
                "confidence": v.confidence,
            }
            for v in result.violations
        ],
        "processed_text": result.processed_text if not result.blocked else "[BLOCKED]",
    }


# ─── IAM Findings ─────────────────────────────────────────────────────────────

@router.get("/iam/findings")
async def list_iam_findings(
    risk_level: Optional[str] = Query(None),
    cloud_provider: Optional[str] = Query(None),
    resolved: bool = Query(False),
    limit: int = Query(100, le=500),
    db: AsyncSession = Depends(get_db),
):
    q = select(IAMFindingDB).where(IAMFindingDB.resolved == resolved)
    if risk_level:
        q = q.where(IAMFindingDB.risk_level == risk_level)
    if cloud_provider:
        q = q.where(IAMFindingDB.cloud_provider == cloud_provider)
    q = q.order_by(IAMFindingDB.detected_at.desc()).limit(limit)

    result = await db.execute(q)
    rows = result.scalars().all()
    return [
        {
            "id": r.id,
            "cloud_provider": r.cloud_provider,
            "identity_type": r.identity_type,
            "identity_name": r.identity_name,
            "resource_name": r.resource_name,
            "permission": r.permission,
            "risk_level": r.risk_level,
            "risk_score": r.risk_score,
            "risk_reason": r.risk_reason,
            "remediation_steps": r.remediation_steps,
            "remediation_cli": r.remediation_cli,
            "resolved": r.resolved,
            "detected_at": r.detected_at.isoformat() if r.detected_at else None,
        }
        for r in rows
    ]


@router.post("/iam/scan")
async def trigger_iam_scan(
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    siem: SIEMRouter = Depends(get_siem),
    alerts: AlertManager = Depends(get_alerts),
):
    """Trigger an asynchronous IAM permissions scan."""
    async def run_iam_scan():
        analyzer = IAMAnalyzer()
        findings = await analyzer.run_full_analysis()
        for finding in findings:
            # Persist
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
            # Emit to SIEM + alert
            await siem.emit_iam_finding(finding)
            if finding.risk_level.value in ("high", "critical"):
                await alerts.alert_iam_finding(finding)
        await db.commit()
        logger.info(f"IAM scan complete: {len(findings)} findings")

    background_tasks.add_task(run_iam_scan)
    return {"message": "IAM scan started", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.patch("/iam/findings/{finding_id}/resolve")
async def resolve_iam_finding(finding_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        update(IAMFindingDB)
        .where(IAMFindingDB.id == finding_id)
        .values(resolved=True, resolved_at=datetime.now(timezone.utc))
    )
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Finding not found")
    await db.commit()
    return {"message": "Finding marked as resolved"}


# ─── Proxy Requests ───────────────────────────────────────────────────────────

@router.get("/proxy/stats")
async def proxy_stats(
    hours: int = Query(24, le=168),
    db: AsyncSession = Depends(get_db),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    total = await db.scalar(select(func.count()).select_from(ProxyRequestDB).where(ProxyRequestDB.created_at >= since))
    blocked = await db.scalar(select(func.count()).select_from(ProxyRequestDB).where(ProxyRequestDB.created_at >= since, ProxyRequestDB.blocked == True))
    avg_latency = await db.scalar(select(func.avg(ProxyRequestDB.latency_ms)).where(ProxyRequestDB.created_at >= since))
    total_tokens = await db.scalar(select(func.sum(ProxyRequestDB.request_tokens + ProxyRequestDB.response_tokens)).where(ProxyRequestDB.created_at >= since))

    return {
        "period_hours": hours,
        "total_requests": total or 0,
        "blocked_requests": blocked or 0,
        "block_rate_pct": round((blocked or 0) / max(total or 1, 1) * 100, 2),
        "avg_latency_ms": round(avg_latency or 0, 2),
        "total_tokens": total_tokens or 0,
    }


# ─── DLP Rules ────────────────────────────────────────────────────────────────

@router.get("/dlp/rules")
async def list_dlp_rules(dlp: DLPEngine = Depends(get_dlp)):
    from src.dlp.engine import BUILTIN_PATTERNS
    return {
        "total_rules": dlp.get_rule_count(),
        "builtin_rules": len(BUILTIN_PATTERNS),
        "rules": [
            {
                "id": r["id"],
                "name": r["name"],
                "category": r["category"],
                "severity": r["severity"],
                "action": r["action"],
            }
            for r in BUILTIN_PATTERNS
        ],
    }


@router.post("/dlp/rules/reload")
async def reload_dlp_rules(dlp: DLPEngine = Depends(get_dlp)):
    dlp.reload_rules()
    return {"message": "DLP rules reloaded", "total_rules": dlp.get_rule_count()}
