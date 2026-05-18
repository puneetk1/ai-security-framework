"""
SQLAlchemy ORM models + Pydantic response schemas.
"""
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field
from sqlalchemy import (Boolean, Column, DateTime, Float, Integer, String,
                        Text, create_engine, event)
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from src.config import settings


class Base(DeclarativeBase):
    pass


# ─── ORM Models ───────────────────────────────────────────────────────────────

class AIServiceDB(Base):
    __tablename__ = "ai_services"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    provider = Column(String(100), nullable=False)
    service_type = Column(String(100))
    resource_name = Column(String(255))
    namespace = Column(String(255))
    endpoint = Column(String(500))
    risk_level = Column(String(20), default="medium")
    discovered_by = Column(String(100))
    env_vars_detected = Column(Text, default="[]")
    metadata = Column(Text, default="{}")
    is_active = Column(Boolean, default=True)
    is_approved = Column(Boolean, default=False)
    discovered_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    notes = Column(Text)


class DLPEventDB(Base):
    __tablename__ = "dlp_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    request_id = Column(String(36))
    user_id = Column(String(255))
    model = Column(String(255))
    action_taken = Column(String(50))
    blocked = Column(Boolean, default=False)
    risk_score = Column(Float, default=0.0)
    violation_count = Column(Integer, default=0)
    violations_json = Column(Text, default="[]")
    direction = Column(String(20), default="request")  # request|response
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class IAMFindingDB(Base):
    __tablename__ = "iam_findings"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    cloud_provider = Column(String(50))
    identity_type = Column(String(100))
    identity_name = Column(String(500))
    resource_name = Column(String(500))
    permission = Column(String(500))
    risk_level = Column(String(20))
    risk_score = Column(Float, default=0.0)
    risk_reason = Column(Text)
    remediation_steps = Column(Text, default="[]")
    remediation_cli = Column(Text)
    remediation_terraform = Column(Text)
    resolved = Column(Boolean, default=False)
    detected_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    resolved_at = Column(DateTime(timezone=True))


class ProxyRequestDB(Base):
    __tablename__ = "proxy_requests"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    user_id = Column(String(255))
    model = Column(String(255))
    provider = Column(String(100))
    request_tokens = Column(Integer, default=0)
    response_tokens = Column(Integer, default=0)
    latency_ms = Column(Float, default=0.0)
    blocked = Column(Boolean, default=False)
    dlp_violations = Column(Integer, default=0)
    risk_score = Column(Float, default=0.0)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


# ─── Pydantic Response Schemas ────────────────────────────────────────────────

class AIService(BaseModel):
    id: str
    provider: str
    service_type: Optional[str] = None
    resource_name: Optional[str] = None
    namespace: Optional[str] = None
    endpoint: Optional[str] = None
    risk_level: str = "medium"
    discovered_by: Optional[str] = None
    env_vars_detected: List[str] = []
    is_active: bool = True
    is_approved: bool = False
    discovered_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    metadata: Dict[str, Any] = {}

    class Config:
        from_attributes = True


class ScanResult(BaseModel):
    scan_id: str
    started_at: datetime
    completed_at: datetime
    services_found: int
    services: List[Dict[str, Any]]


class DashboardStats(BaseModel):
    total_ai_services: int
    approved_services: int
    unapproved_services: int
    high_risk_services: int
    total_dlp_events_24h: int
    blocked_requests_24h: int
    iam_findings_open: int
    critical_iam_findings: int
    total_proxy_requests_24h: int
    top_models: List[Dict[str, Any]]
    risk_breakdown: Dict[str, int]


# ─── DB Session Factory ───────────────────────────────────────────────────────

engine = create_async_engine(
    settings.database_url.replace("postgresql://", "postgresql+asyncpg://"),
    echo=settings.debug,
    pool_size=10,
    max_overflow=20,
)

AsyncSessionLocal = sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
