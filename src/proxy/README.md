# AI Proxy Middleware

The security middleware layer that sits between your applications and LiteLLM.
Every AI API call flows through this pipeline before reaching the AI provider.

## Request pipeline

```
Application
    │
    ▼  POST /v1/chat/completions
┌───────────────────────────────┐
│ 1. Authenticate user          │  Extract user identity from header/token
│ 2. Rate limit check           │  Sliding-window: 100 req/min per user
│ 3. DLP scan (request)         │  Inspect prompt for PII/secrets/attacks
│    ├─ BLOCK → HTTP 403        │  Violation too severe — reject + alert
│    └─ REDACT → sanitise       │  Replace sensitive data, continue
│ 4. Forward to LiteLLM         │  Swap auth, route to configured provider
│ 5. DLP scan (response)        │  Inspect AI response for data leakage
│    └─ REDACT if needed        │  Sanitise response before returning
│ 6. Audit log to SIEM          │  Log tokens, latency, user, model, DLP hits
└───────────────────────────────┘
    │
    ▼
Application receives response
```

## Supported endpoints

| Endpoint | Description |
|---|---|
| `POST /v1/chat/completions` | OpenAI-compatible chat |
| `POST /v1/completions` | Legacy completions |
| `POST /v1/embeddings` | Embedding generation |

All endpoints are OpenAI-API compatible. Drop-in replacement for any SDK.

## Using the proxy

```python
# Python — OpenAI SDK
from openai import OpenAI
client = OpenAI(
    base_url="http://ai-security-api:8080/v1",
    api_key="your-user-key"
)

# Node.js — OpenAI SDK
import OpenAI from "openai";
const client = new OpenAI({
  baseURL: "http://ai-security-api:8080/v1",
  apiKey: "your-user-key"
});

# curl
curl http://ai-security-api:8080/v1/chat/completions \
  -H "Authorization: Bearer your-key" \
  -H "X-User-ID: alice@company.com" \
  -d '{"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello"}]}'
```

Pass `X-User-ID` header for per-user audit trails and rate limiting.

## What happens when DLP blocks a request

```json
HTTP 403 Forbidden
{
  "error": "Request blocked by DLP policy",
  "request_id": "a1b2c3d4-5678-...",
  "violations": [
    {
      "rule": "US Social Security Number",
      "category": "pii",
      "severity": "critical"
    }
  ]
}
```

The block is logged to SIEM, and an alert fires to all configured channels.

## Rate limiting

Default: 100 requests per minute per `X-User-ID`.
Exceeding the limit returns `HTTP 429` and logs a medium-severity SIEM event.

Configure via environment (future: per-user via LiteLLM virtual keys).
