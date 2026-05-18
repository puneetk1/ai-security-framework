"""
Alert & Notification System
Delivers security alerts via Slack, Microsoft Teams, Email, and PagerDuty.
Supports severity-based routing and rate limiting.
"""
import asyncio
import json
import logging
import smtplib
import time
from collections import defaultdict
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, List, Optional

import aiohttp

from src.config import settings

logger = logging.getLogger(__name__)

SEVERITY_COLORS = {
    "low": "#36a64f",       # green
    "medium": "#f2c744",    # yellow
    "high": "#ff8c00",      # orange
    "critical": "#d00000",  # red
}

SEVERITY_EMOJI = {
    "low": "ℹ️",
    "medium": "⚠️",
    "high": "🔴",
    "critical": "🚨",
}

SEVERITY_LEVELS = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class RateLimiter:
    """Simple in-memory rate limiter to prevent alert flooding."""

    def __init__(self, max_per_minute: int = 10):
        self._counts: Dict[str, List[float]] = defaultdict(list)
        self._max = max_per_minute

    def allow(self, key: str) -> bool:
        now = time.time()
        window_start = now - 60
        self._counts[key] = [t for t in self._counts[key] if t > window_start]
        if len(self._counts[key]) >= self._max:
            return False
        self._counts[key].append(now)
        return True


class AlertManager:
    """Routes and delivers security alerts to all configured channels."""

    def __init__(self):
        self._rate_limiter = RateLimiter(max_per_minute=20)
        self._min_severity = SEVERITY_LEVELS.get(settings.alert_min_severity, 2)

    async def send_alert(
        self,
        title: str,
        message: str,
        severity: str,
        details: Optional[Dict[str, Any]] = None,
        alert_key: str = "default",
    ) -> None:
        """Send alert to all configured channels if severity threshold is met."""
        level = SEVERITY_LEVELS.get(severity.lower(), 1)
        if level < self._min_severity:
            return

        if not self._rate_limiter.allow(f"{alert_key}:{severity}"):
            logger.debug(f"Alert rate-limited for key={alert_key}")
            return

        tasks = []
        if settings.slack_webhook_url:
            tasks.append(self._send_slack(title, message, severity, details))
        if settings.teams_webhook_url:
            tasks.append(self._send_teams(title, message, severity, details))
        if settings.email_to and settings.email_smtp_host:
            tasks.append(self._send_email(title, message, severity, details))
        if settings.pagerduty_routing_key and level >= 3:
            tasks.append(self._send_pagerduty(title, message, severity, details, alert_key))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for i, r in enumerate(results):
                if isinstance(r, Exception):
                    logger.warning(f"Alert delivery failed for task {i}: {r}")

    async def _send_slack(
        self,
        title: str,
        message: str,
        severity: str,
        details: Optional[Dict] = None,
    ) -> None:
        emoji = SEVERITY_EMOJI.get(severity, "🔔")
        color = SEVERITY_COLORS.get(severity, "#cccccc")

        fields = []
        if details:
            for k, v in list(details.items())[:8]:  # Max 8 fields
                fields.append({
                    "type": "mrkdwn",
                    "text": f"*{k}*\n{str(v)[:200]}",
                    "short": True,
                })

        payload = {
            "channel": settings.slack_channel,
            "attachments": [
                {
                    "color": color,
                    "blocks": [
                        {
                            "type": "header",
                            "text": {"type": "plain_text", "text": f"{emoji} {title}"},
                        },
                        {
                            "type": "section",
                            "text": {"type": "mrkdwn", "text": message},
                        },
                        *(
                            [{
                                "type": "section",
                                "fields": fields,
                            }]
                            if fields else []
                        ),
                        {
                            "type": "context",
                            "elements": [
                                {
                                    "type": "mrkdwn",
                                    "text": f"Severity: *{severity.upper()}* | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} | AI Security Framework",
                                }
                            ],
                        },
                    ],
                }
            ],
        }

        async with aiohttp.ClientSession() as session:
            async with session.post(
                settings.slack_webhook_url,
                json=payload,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(f"Slack returned {resp.status}: {body[:100]}")

    async def _send_teams(
        self,
        title: str,
        message: str,
        severity: str,
        details: Optional[Dict] = None,
    ) -> None:
        color = SEVERITY_COLORS.get(severity, "#cccccc").lstrip("#")
        emoji = SEVERITY_EMOJI.get(severity, "🔔")

        facts = []
        if details:
            for k, v in list(details.items())[:6]:
                facts.append({"name": k, "value": str(v)[:200]})

        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color,
            "summary": f"{emoji} {title}",
            "sections": [
                {
                    "activityTitle": f"{emoji} **{title}**",
                    "activitySubtitle": f"Severity: {severity.upper()} | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
                    "activityText": message,
                    "facts": facts,
                }
            ],
        }

        async with aiohttp.ClientSession() as session:
            async with session.post(
                settings.teams_webhook_url,
                json=payload,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status not in (200, 202):
                    raise RuntimeError(f"Teams returned {resp.status}")

    async def _send_email(
        self,
        title: str,
        message: str,
        severity: str,
        details: Optional[Dict] = None,
    ) -> None:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None, self._send_email_sync, title, message, severity, details
        )

    def _send_email_sync(
        self,
        title: str,
        message: str,
        severity: str,
        details: Optional[Dict] = None,
    ) -> None:
        color = SEVERITY_COLORS.get(severity, "#cccccc")
        emoji = SEVERITY_EMOJI.get(severity, "🔔")

        details_html = ""
        if details:
            rows = "".join(
                f"<tr><td style='padding:4px 8px;font-weight:bold;background:#f5f5f5'>{k}</td>"
                f"<td style='padding:4px 8px'>{str(v)[:300]}</td></tr>"
                for k, v in details.items()
            )
            details_html = f"<table border='0' cellpadding='0' cellspacing='0' width='100%'>{rows}</table>"

        html_body = f"""
        <html><body style="font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto;">
          <div style="background: {color}; padding: 16px; border-radius: 4px 4px 0 0;">
            <h2 style="color: white; margin: 0">{emoji} {title}</h2>
            <p style="color: white; margin: 4px 0 0">Severity: {severity.upper()} | AI Security Framework</p>
          </div>
          <div style="border: 1px solid #ddd; padding: 16px; border-radius: 0 0 4px 4px;">
            <p>{message}</p>
            {details_html}
            <hr>
            <small style="color: #999">Generated at {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}</small>
          </div>
        </body></html>
        """

        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[{severity.upper()}] AI Security Alert: {title}"
        msg["From"] = settings.email_from
        msg["To"] = ", ".join(settings.email_to_list)
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(settings.email_smtp_host, settings.email_smtp_port) as smtp:
            smtp.ehlo()
            smtp.starttls()
            if settings.email_smtp_user and settings.email_smtp_password:
                smtp.login(settings.email_smtp_user, settings.email_smtp_password)
            smtp.sendmail(settings.email_from, settings.email_to_list, msg.as_string())

    async def _send_pagerduty(
        self,
        title: str,
        message: str,
        severity: str,
        details: Optional[Dict] = None,
        dedup_key: str = "default",
    ) -> None:
        pd_severity = {"low": "info", "medium": "warning", "high": "error", "critical": "critical"}.get(severity, "warning")

        payload = {
            "routing_key": settings.pagerduty_routing_key,
            "event_action": "trigger",
            "dedup_key": f"ai-security-{dedup_key}",
            "payload": {
                "summary": f"{title}: {message[:200]}",
                "severity": pd_severity,
                "source": "AI Security Framework",
                "component": "ai-security",
                "group": "ai-security",
                "class": "security",
                "custom_details": details or {},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        }

        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://events.pagerduty.com/v2/enqueue",
                json=payload,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status not in (200, 202):
                    body = await resp.text()
                    raise RuntimeError(f"PagerDuty returned {resp.status}: {body[:200]}")

    # ─── Pre-built Alert Templates ─────────────────────────────────────────────

    async def alert_dlp_violation(self, dlp_result, user_id: str, model: str) -> None:
        severity = dlp_result.highest_severity.value if dlp_result.violations else "low"
        await self.send_alert(
            title="DLP Violation Detected",
            message=f"{'BLOCKED' if dlp_result.blocked else 'Flagged'}: {len(dlp_result.violations)} DLP rule(s) triggered in AI request",
            severity=severity,
            details={
                "User": user_id,
                "Model": model,
                "Action": dlp_result.action.value.upper(),
                "Risk Score": f"{dlp_result.risk_score:.2f}",
                "Violations": ", ".join(v.rule_name for v in dlp_result.violations[:5]),
                "Request ID": dlp_result.request_id,
            },
            alert_key=f"dlp-{user_id}",
        )

    async def alert_new_ai_service_discovered(self, service: Dict) -> None:
        await self.send_alert(
            title="New AI Service Discovered",
            message=f"Unregistered AI service detected: {service.get('provider', 'unknown')} at {service.get('endpoint', 'N/A')}",
            severity=service.get("risk_level", "medium"),
            details={
                "Provider": service.get("provider"),
                "Type": service.get("service_type"),
                "Endpoint": service.get("endpoint", "N/A"),
                "Resource": service.get("resource_name", "N/A"),
                "Namespace": service.get("namespace", "N/A"),
                "Risk Level": service.get("risk_level"),
                "Discovered By": service.get("discovered_by"),
            },
            alert_key=f"discovery-{service.get('id', 'unknown')}",
        )

    async def alert_iam_finding(self, finding) -> None:
        await self.send_alert(
            title="AI Service Over-Permission Detected",
            message=f"{finding.identity_name} has excessive permission: {finding.permission}",
            severity=finding.risk_level.value,
            details={
                "Cloud Provider": finding.cloud_provider,
                "Identity": finding.identity_name,
                "Identity Type": finding.identity_type,
                "Resource": finding.resource_name,
                "Permission": finding.permission,
                "Risk Score": f"{finding.risk_score:.2f}",
                "Reason": finding.risk_reason,
                "Remediation": finding.remediation_steps[0] if finding.remediation_steps else "N/A",
            },
            alert_key=f"iam-{finding.finding_id}",
        )

    async def alert_prompt_injection(self, request_id: str, user_id: str, model: str) -> None:
        await self.send_alert(
            title="Prompt Injection Attempt Blocked",
            message=f"User {user_id} attempted a prompt injection attack against {model}. Request blocked.",
            severity="high",
            details={
                "Request ID": request_id,
                "User": user_id,
                "Model": model,
                "Action": "BLOCKED",
            },
            alert_key=f"injection-{user_id}",
        )
