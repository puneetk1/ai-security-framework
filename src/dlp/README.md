# DLP Engine — Data Loss Prevention

The DLP engine inspects every prompt sent to and every response received from AI services.
It acts as the Symantec-style security layer sitting between your users and the AI providers.

## Detection layers

### Layer 1 — Regex rules (25+ built-in)

| Category | Examples |
|---|---|
| **Financial** | Credit cards (Visa/MC/Amex), IBAN, SWIFT/BIC, account numbers |
| **PII** | Email, US phone, SSN, passport, driver's license, date of birth |
| **PHI** | Medical record numbers |
| **Secrets** | OpenAI/Anthropic/AWS/GitHub/Slack/Stripe API keys, private keys, DB connection strings |
| **Infrastructure** | Internal RFC1918 IPs, internal hostnames |
| **AI Attacks** | Prompt injection, jailbreak attempts, data exfiltration commands |

### Layer 2 — Presidio NLP (Microsoft, MIT license)

Named-entity recognition using spaCy detects:
`PERSON · EMAIL_ADDRESS · PHONE_NUMBER · CREDIT_CARD · US_SSN · US_PASSPORT · IBAN · MEDICAL_LICENSE · IP_ADDRESS`

## Actions per rule

| Action | Behaviour |
|---|---|
| `allow` | Log only, no intervention |
| `alert` | Log + send notification, pass request through |
| `redact` | Replace matched text with `[REDACTED-CATEGORY]`, pass through |
| `block` | Reject the request entirely with HTTP 403, log + alert |

## Risk scoring

Every inspection produces a `risk_score` (0.0–1.0) based on:
- Number of violations
- Severity of each violation
- Confidence of the detection

## Adding custom patterns

Edit `configs/dlp_patterns.yaml` — no code changes or restarts needed (use the reload API):

```yaml
- id: "MY_INTERNAL_CODE"
  name: "Internal Project Code"
  category: "confidential"
  pattern: "PROJ-[A-Z]{3}-\\d{6}"
  severity: "high"
  action: "redact"
  confidence: 0.90
```

```bash
POST /api/v1/dlp/rules/reload     # hot-reload patterns
POST /api/v1/dlp/test             # test text against all rules
GET  /api/v1/dlp/rules            # list active rules
GET  /api/v1/dlp/events           # violation history
```

## Configuration

```bash
DLP_ENABLED=true
DLP_BLOCK_ON_VIOLATION=true        # block on any violation meeting threshold
DLP_ALERT_THRESHOLD=medium         # minimum severity that triggers a block
PRESIDIO_ENABLED=true              # NLP-based PII detection
DLP_PATTERNS_PATH=/app/configs/dlp_patterns.yaml
```
