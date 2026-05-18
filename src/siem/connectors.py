"""
SIEM / SOAR Connectors
Sends structured security events to Elasticsearch, Splunk, QRadar,
syslog, or any webhook-based SOAR platform.
All events follow OCSF (Open Cybersecurity Schema Framework) format.
"""
import asyncio
import json
import logging
import socket
import ssl
import struct
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

import aiohttp

from src.config import settings

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# OCSF event class IDs
OCSF_CLASSES = {
    "dlp_violation": 4007,          # Data Loss Prevention
    "service_discovery": 5019,      # Software Inventory Info
    "iam_finding": 3005,            # IAM Policy Analysis
    "proxy_request": 4001,          # Network Activity
    "alert": 2001,                  # Security Finding
}


def build_ocsf_event(
    event_type: str,
    severity: str,
    message: str,
    data: Dict[str, Any],
    source_service: str = "ai-security-framework",
) -> Dict[str, Any]:
    """Build an OCSF-compliant security event."""
    now = int(time.time() * 1000)
    return {
        "time": now,
        "time_dt": datetime.now(timezone.utc).isoformat(),
        "uid": str(uuid4()),
        "class_uid": OCSF_CLASSES.get(event_type, 2001),
        "class_name": event_type,
        "category_uid": 4,
        "category_name": "Network Activity",
        "activity_id": 1,
        "severity_id": SEVERITY_MAP.get(severity, 1),
        "severity": severity.upper(),
        "message": message,
        "status": "New",
        "metadata": {
            "version": "1.0.0",
            "product": {
                "name": "AI Security Framework",
                "vendor_name": "Enterprise AI Security",
                "version": "1.0.0",
            },
            "log_name": "ai-security",
            "logged_time": now,
        },
        "src_endpoint": {
            "name": source_service,
        },
        "data": data,
        "raw_data": json.dumps(data),
    }


class SIEMRouter:
    """Routes security events to configured SIEM and SOAR platforms."""

    def __init__(self):
        self._connectors: List["BaseSIEMConnector"] = []
        self._soar_connector: Optional["SOARConnector"] = None
        self._setup_connectors()

    def _setup_connectors(self) -> None:
        siem_type = settings.siem_type.lower()
        if siem_type == "elastic" and settings.elastic_url:
            self._connectors.append(ElasticsearchConnector())
        elif siem_type == "splunk" and settings.splunk_hec_url:
            self._connectors.append(SplunkHECConnector())
        elif siem_type == "qradar" and settings.qradar_host:
            self._connectors.append(QRadarConnector())
        elif siem_type == "syslog" and settings.syslog_host:
            self._connectors.append(SyslogConnector())
        elif siem_type == "webhook" and settings.siem_webhook_url:
            self._connectors.append(WebhookConnector(settings.siem_webhook_url))

        # Always add a local log connector as fallback
        self._connectors.append(LocalFileConnector())

        if settings.soar_enabled:
            self._soar_connector = SOARConnector()

        logger.info(f"SIEM router initialized with {len(self._connectors)} connector(s)")

    async def emit(
        self,
        event_type: str,
        severity: str,
        message: str,
        data: Dict[str, Any],
        source: str = "ai-security-framework",
    ) -> None:
        """Emit an event to all configured SIEM connectors."""
        event = build_ocsf_event(event_type, severity, message, data, source)

        tasks = [conn.send(event) for conn in self._connectors]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"SIEM connector {type(self._connectors[i]).__name__} failed: {result}")

        # Route to SOAR for high/critical events
        if settings.soar_enabled and self._soar_connector:
            if SEVERITY_MAP.get(severity, 0) >= 3:
                await self._soar_connector.create_incident(event)

    async def emit_dlp_violation(self, dlp_result, request_metadata: Dict) -> None:
        await self.emit(
            event_type="dlp_violation",
            severity=dlp_result.highest_severity.value if dlp_result.violations else "low",
            message=f"DLP violation: {len(dlp_result.violations)} rule(s) triggered",
            data={
                "request_id": dlp_result.request_id,
                "action_taken": dlp_result.action.value,
                "blocked": dlp_result.blocked,
                "risk_score": dlp_result.risk_score,
                "violation_count": len(dlp_result.violations),
                "violations": [
                    {
                        "rule_id": v.rule_id,
                        "rule_name": v.rule_name,
                        "category": v.category,
                        "severity": v.severity.value,
                        "confidence": v.confidence,
                    }
                    for v in dlp_result.violations
                ],
                "request_metadata": request_metadata,
            },
        )

    async def emit_discovery(self, services: List[Dict]) -> None:
        await self.emit(
            event_type="service_discovery",
            severity="medium",
            message=f"AI service discovery scan: {len(services)} services found",
            data={
                "services_count": len(services),
                "services_by_provider": self._count_by_field(services, "provider"),
                "services_by_risk": self._count_by_field(services, "risk_level"),
                "services": [
                    {
                        "id": s.get("id"),
                        "provider": s.get("provider"),
                        "service_type": s.get("service_type"),
                        "endpoint": s.get("endpoint"),
                        "risk_level": s.get("risk_level"),
                    }
                    for s in services
                ],
            },
        )

    async def emit_iam_finding(self, finding) -> None:
        await self.emit(
            event_type="iam_finding",
            severity=finding.risk_level.value,
            message=f"IAM over-permission: {finding.identity_name} has {finding.permission}",
            data={
                "finding_id": finding.finding_id,
                "cloud_provider": finding.cloud_provider,
                "identity_type": finding.identity_type,
                "identity_name": finding.identity_name,
                "resource_name": finding.resource_name,
                "permission": finding.permission,
                "risk_score": finding.risk_score,
                "risk_reason": finding.risk_reason,
                "remediation_steps": finding.remediation_steps,
                "remediation_cli": finding.remediation_cli,
            },
        )

    async def emit_proxy_request(
        self,
        user_id: str,
        model: str,
        provider: str,
        request_tokens: int,
        response_tokens: int,
        latency_ms: float,
        blocked: bool,
        metadata: Dict,
    ) -> None:
        await self.emit(
            event_type="proxy_request",
            severity="low" if not blocked else "high",
            message=f"AI proxy request: {model} ({'BLOCKED' if blocked else 'allowed'})",
            data={
                "user_id": user_id,
                "model": model,
                "provider": provider,
                "request_tokens": request_tokens,
                "response_tokens": response_tokens,
                "latency_ms": latency_ms,
                "blocked": blocked,
                "metadata": metadata,
            },
        )

    @staticmethod
    def _count_by_field(items: List[Dict], field: str) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for item in items:
            key = item.get(field, "unknown")
            counts[key] = counts.get(key, 0) + 1
        return counts


class BaseSIEMConnector:
    async def send(self, event: Dict[str, Any]) -> None:
        raise NotImplementedError


class ElasticsearchConnector(BaseSIEMConnector):
    """Ships events to Elasticsearch via REST API."""

    def __init__(self):
        self.url = settings.elastic_url.rstrip("/")
        self.index = settings.elastic_index
        self.api_key = settings.elastic_api_key

    async def send(self, event: Dict[str, Any]) -> None:
        index = f"{self.index}-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"

        async with aiohttp.ClientSession() as session:
            async with session.post(
                f"{self.url}/{index}/_doc",
                headers=headers,
                json=event,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status not in (200, 201):
                    body = await resp.text()
                    raise RuntimeError(f"Elastic returned {resp.status}: {body[:200]}")


class SplunkHECConnector(BaseSIEMConnector):
    """Ships events to Splunk via HTTP Event Collector."""

    def __init__(self):
        self.url = settings.splunk_hec_url.rstrip("/")
        self.token = settings.splunk_hec_token
        self.index = settings.splunk_index

    async def send(self, event: Dict[str, Any]) -> None:
        payload = {
            "time": event.get("time", int(time.time())),
            "sourcetype": "ai:security:event",
            "index": self.index,
            "source": "ai-security-framework",
            "host": socket.gethostname(),
            "event": event,
        }
        headers = {
            "Authorization": f"Splunk {self.token}",
            "Content-Type": "application/json",
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(
                f"{self.url}/services/collector/event",
                headers=headers,
                json=payload,
                ssl=False,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(f"Splunk HEC returned {resp.status}: {body[:200]}")


class QRadarConnector(BaseSIEMConnector):
    """Ships events to IBM QRadar via syslog (CEF format)."""

    def __init__(self):
        self.host = settings.qradar_host
        self.port = settings.qradar_port

    async def send(self, event: Dict[str, Any]) -> None:
        # Build CEF syslog message
        severity_id = event.get("severity_id", 1)
        cef_severity = min(10, severity_id * 2)
        cef_message = (
            f"CEF:0|EnterpriseAISec|AISecurityFramework|1.0|"
            f"{event.get('class_uid', 2001)}|"
            f"{event.get('class_name', 'security_event')}|"
            f"{cef_severity}|"
            f"uid={event.get('uid', '')} "
            f"msg={event.get('message', '')[:200]} "
            f"data={json.dumps(event.get('data', {}))[:500]}"
        )

        syslog_msg = f"<{14}>1 {event.get('time_dt', '')} {socket.gethostname()} ai-security - - - {cef_message}\n"
        await self._send_udp(syslog_msg.encode())

    async def _send_udp(self, data: bytes) -> None:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None, self._udp_send, data
        )

    def _udp_send(self, data: bytes) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(data, (self.host, self.port))


class SyslogConnector(BaseSIEMConnector):
    """Ships events to syslog (RFC 5424 format)."""

    def __init__(self):
        self.host = settings.syslog_host
        self.port = settings.syslog_port

    async def send(self, event: Dict[str, Any]) -> None:
        severity_id = event.get("severity_id", 1)
        priority = 16 * 8 + max(0, 7 - severity_id)  # local0, severity mapped
        msg = (
            f"<{priority}>1 {event.get('time_dt', '')} "
            f"{socket.gethostname()} ai-security - - - "
            f"[AI_SECURITY uid=\"{event.get('uid', '')}\" "
            f"severity=\"{event.get('severity', 'INFO')}\" "
            f"class=\"{event.get('class_name', '')}\"] "
            f"{event.get('message', '')}\n"
        )
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._tcp_send, msg.encode())

    def _tcp_send(self, data: bytes) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect((self.host, self.port))
            s.sendall(data)


class WebhookConnector(BaseSIEMConnector):
    """Ships events to any HTTP webhook endpoint."""

    def __init__(self, url: str):
        self.url = url

    async def send(self, event: Dict[str, Any]) -> None:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                self.url,
                json=event,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status >= 400:
                    body = await resp.text()
                    raise RuntimeError(f"Webhook returned {resp.status}: {body[:200]}")


class LocalFileConnector(BaseSIEMConnector):
    """Writes all events to a structured JSON log file."""

    def __init__(self, log_path: str = "/var/log/ai-security/events.jsonl"):
        import os
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        self.log_path = log_path

    async def send(self, event: Dict[str, Any]) -> None:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._write, event)

    def _write(self, event: Dict[str, Any]) -> None:
        with open(self.log_path, "a") as f:
            f.write(json.dumps(event) + "\n")


class SOARConnector:
    """Sends high-severity incidents to SOAR platforms."""

    async def create_incident(self, event: Dict[str, Any]) -> None:
        soar_type = settings.soar_type.lower()
        if soar_type == "phantom":
            await self._send_to_phantom(event)
        elif soar_type == "xsoar":
            await self._send_to_xsoar(event)
        else:
            await self._send_webhook(event)

    async def _send_webhook(self, event: Dict[str, Any]) -> None:
        if not settings.soar_webhook_url:
            return
        payload = {
            "name": f"AI Security Incident: {event.get('message', '')[:100]}",
            "severity": event.get("severity_id", 2),
            "description": json.dumps(event.get("data", {}), indent=2),
            "source": "AI Security Framework",
            "event_id": event.get("uid"),
        }
        headers = {}
        if settings.soar_api_key:
            headers["Authorization"] = f"Bearer {settings.soar_api_key}"

        async with aiohttp.ClientSession() as session:
            async with session.post(
                settings.soar_webhook_url,
                json=payload,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status >= 400:
                    logger.warning(f"SOAR webhook returned {resp.status}")

    async def _send_to_phantom(self, event: Dict[str, Any]) -> None:
        payload = {
            "label": "ai_security",
            "name": event.get("message", "AI Security Event"),
            "sensitivity": "red",
            "severity": "high" if event.get("severity_id", 1) >= 3 else "medium",
            "cef": event.get("data", {}),
        }
        await self._send_webhook({"data": payload})

    async def _send_to_xsoar(self, event: Dict[str, Any]) -> None:
        payload = {
            "name": event.get("message", "AI Security Incident"),
            "type": "AI Security",
            "severity": event.get("severity_id", 1),
            "details": json.dumps(event.get("data", {})),
            "rawJSON": json.dumps(event),
        }
        await self._send_webhook({"data": payload})
