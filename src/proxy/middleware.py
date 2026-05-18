"""
AI Proxy Security Middleware
Intercepts all AI API calls routed through LiteLLM proxy.
Applies DLP inspection, rate limiting, audit logging, and access control.
Acts as the Symantec-layer between users and AI providers.
"""
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

import aiohttp
from fastapi import HTTPException, Request, status

from src.config import settings
from src.dlp.engine import DLPEngine, Action
from src.notifications.alerts import AlertManager
from src.siem.connectors import SIEMRouter

logger = logging.getLogger(__name__)


class AIProxyMiddleware:
    """
    Security middleware that wraps every LiteLLM proxy request.
    Pipeline: authenticate → DLP scan → proxy to LiteLLM → DLP scan response → log
    """

    def __init__(self, dlp: DLPEngine, siem: SIEMRouter, alerts: AlertManager):
        self.dlp = dlp
        self.siem = siem
        self.alerts = alerts
        self._request_counts: Dict[str, List[float]] = {}

    async def process_request(self, request: Request) -> Dict[str, Any]:
        """Process an incoming AI API request through the security pipeline."""
        start_time = time.monotonic()
        request_id = str(uuid4())

        # Extract metadata
        user_id = request.headers.get("x-user-id", request.headers.get("authorization", "anonymous")[:20])
        api_key = request.headers.get("authorization", "").replace("Bearer ", "")

        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON body")

        model = body.get("model", "unknown")
        messages = body.get("messages", [])
        prompt_text = self._extract_text_from_messages(messages)

        logger.info(f"[{request_id}] Incoming AI request: model={model} user={user_id}")

        # ── Rate Limiting ──────────────────────────────────────────────────────
        if not self._check_rate_limit(user_id):
            await self.siem.emit(
                event_type="proxy_request",
                severity="medium",
                message=f"Rate limit exceeded for user {user_id}",
                data={"user_id": user_id, "model": model, "request_id": request_id},
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="AI API rate limit exceeded",
            )

        # ── DLP Scan: Request ──────────────────────────────────────────────────
        dlp_result = await self.dlp.inspect(
            text=prompt_text,
            context_metadata={"user_id": user_id, "model": model, "request_id": request_id},
        )

        if dlp_result.violations:
            await self.siem.emit_dlp_violation(
                dlp_result,
                request_metadata={
                    "user_id": user_id,
                    "model": model,
                    "request_id": request_id,
                    "direction": "request",
                },
            )

            # Check for prompt injection specifically
            injection_violations = [v for v in dlp_result.violations if v.category == "ai_attack"]
            if injection_violations:
                await self.alerts.alert_prompt_injection(request_id, user_id, model)

            if dlp_result.blocked:
                await self.alerts.alert_dlp_violation(dlp_result, user_id, model)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "Request blocked by DLP policy",
                        "request_id": request_id,
                        "violations": [
                            {
                                "rule": v.rule_name,
                                "category": v.category,
                                "severity": v.severity.value,
                            }
                            for v in dlp_result.violations
                        ],
                    },
                )

            # Apply redaction to the request if not blocked
            if dlp_result.action == Action.REDACT:
                body = self._apply_redaction_to_body(body, messages, dlp_result.processed_text)

        # ── Forward to LiteLLM ─────────────────────────────────────────────────
        litellm_url = f"http://{settings.litellm_proxy_host}:{settings.litellm_proxy_port}"

        response_data = await self._forward_to_litellm(
            path=str(request.url.path),
            body=body,
            headers=dict(request.headers),
            litellm_url=litellm_url,
        )

        # ── DLP Scan: Response ─────────────────────────────────────────────────
        response_text = self._extract_response_text(response_data)
        if response_text:
            resp_dlp = await self.dlp.inspect(
                text=response_text,
                context_metadata={"request_id": request_id, "direction": "response"},
            )
            if resp_dlp.violations:
                await self.siem.emit_dlp_violation(
                    resp_dlp,
                    request_metadata={"request_id": request_id, "direction": "response"},
                )
                if resp_dlp.blocked:
                    response_data = self._sanitize_response(response_data, resp_dlp.processed_text)

        # ── Audit Log ──────────────────────────────────────────────────────────
        latency_ms = (time.monotonic() - start_time) * 1000
        usage = response_data.get("usage", {})

        await self.siem.emit_proxy_request(
            user_id=user_id,
            model=model,
            provider=response_data.get("model", model),
            request_tokens=usage.get("prompt_tokens", 0),
            response_tokens=usage.get("completion_tokens", 0),
            latency_ms=latency_ms,
            blocked=dlp_result.blocked,
            metadata={
                "request_id": request_id,
                "dlp_violations": len(dlp_result.violations),
                "risk_score": dlp_result.risk_score,
            },
        )

        response_data["x_request_id"] = request_id
        return response_data

    async def _forward_to_litellm(
        self,
        path: str,
        body: Dict,
        headers: Dict,
        litellm_url: str,
    ) -> Dict:
        """Forward the sanitized request to the LiteLLM proxy."""
        # Replace the incoming auth with master key for internal routing
        forward_headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {settings.litellm_master_key}",
        }
        # Pass through non-sensitive headers
        for h in ["x-user-id", "x-request-id"]:
            if h in headers:
                forward_headers[h] = headers[h]

        async with aiohttp.ClientSession() as session:
            async with session.post(
                f"{litellm_url}{path}",
                json=body,
                headers=forward_headers,
                timeout=aiohttp.ClientTimeout(total=120),
            ) as resp:
                if resp.status >= 400:
                    error_body = await resp.text()
                    raise HTTPException(status_code=resp.status, detail=error_body)
                return await resp.json()

    def _extract_text_from_messages(self, messages: List[Dict]) -> str:
        """Extract all text content from OpenAI-format messages."""
        parts = []
        for msg in messages:
            content = msg.get("content", "")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        parts.append(block.get("text", ""))
        return "\n".join(parts)

    def _extract_response_text(self, response: Dict) -> str:
        """Extract text from LiteLLM response."""
        parts = []
        for choice in response.get("choices", []):
            message = choice.get("message", {})
            content = message.get("content", "")
            if content:
                parts.append(content)
        return "\n".join(parts)

    def _apply_redaction_to_body(
        self, body: Dict, original_messages: List[Dict], redacted_text: str
    ) -> Dict:
        """Replace original text in messages with redacted version."""
        # Simple replacement: rebuild message list with redacted content
        new_body = dict(body)
        if original_messages:
            # For simplicity, redact the last user message's content
            new_messages = []
            for msg in original_messages:
                if msg.get("role") == "user":
                    new_msg = dict(msg)
                    new_msg["content"] = redacted_text
                    new_messages.append(new_msg)
                else:
                    new_messages.append(msg)
            new_body["messages"] = new_messages
        return new_body

    def _sanitize_response(self, response: Dict, redacted_text: str) -> Dict:
        """Replace response content with redacted version."""
        new_response = dict(response)
        new_choices = []
        for choice in response.get("choices", []):
            new_choice = dict(choice)
            new_choice["message"] = {
                "role": "assistant",
                "content": redacted_text,
            }
            new_choices.append(new_choice)
        new_response["choices"] = new_choices
        return new_response

    def _check_rate_limit(
        self, user_id: str, max_requests: int = 100, window_seconds: int = 60
    ) -> bool:
        """Simple sliding-window rate limiter."""
        now = time.time()
        window_start = now - window_seconds
        timestamps = self._request_counts.get(user_id, [])
        timestamps = [t for t in timestamps if t > window_start]
        if len(timestamps) >= max_requests:
            return False
        timestamps.append(now)
        self._request_counts[user_id] = timestamps
        return True
