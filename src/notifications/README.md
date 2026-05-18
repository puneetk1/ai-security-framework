# Alert & Notification System

Delivers security alerts to your team across Slack, Microsoft Teams, Email, and PagerDuty.

## Supported channels

| Channel | Trigger | Config |
|---|---|---|
| **Slack** | All alerts meeting severity threshold | `SLACK_WEBHOOK_URL` |
| **Microsoft Teams** | All alerts meeting severity threshold | `TEAMS_WEBHOOK_URL` |
| **Email** | All alerts meeting severity threshold | `EMAIL_SMTP_*` |
| **PagerDuty** | High + Critical only | `PAGERDUTY_ROUTING_KEY` |

## Severity routing

```
ALERT_MIN_SEVERITY=medium   →  low events silenced, medium/high/critical delivered

PagerDuty only fires for:   high + critical
```

## Built-in alert templates

| Alert | Severity | Triggered when |
|---|---|---|
| DLP Violation | Violation severity | DLP rule hit in any AI request |
| New AI Service Discovered | Service risk level | Unapproved AI service found in scan |
| IAM Over-Permission | Finding risk level | IAM scan detects excessive permissions |
| Prompt Injection Blocked | High | Prompt injection or jailbreak attempt detected |

## Rate limiting

Alerts are rate-limited to **20 per minute per key** to prevent notification flooding during incidents.
PagerDuty uses dedup keys so repeated alerts for the same issue don't page repeatedly.

## Configuration

```bash
# Slack
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T.../B.../...
SLACK_CHANNEL=#ai-security-alerts

# Teams
TEAMS_WEBHOOK_URL=https://outlook.office.com/webhook/...

# Email
EMAIL_SMTP_HOST=smtp.company.com
EMAIL_SMTP_PORT=587
EMAIL_SMTP_USER=alerts@company.com
EMAIL_SMTP_PASSWORD=...
EMAIL_FROM=ai-security@company.com
EMAIL_TO=soc@company.com,security@company.com

# PagerDuty
PAGERDUTY_ROUTING_KEY=your-integration-key

# Minimum severity to deliver (low | medium | high | critical)
ALERT_MIN_SEVERITY=medium
```

## Slack message example

```
🚨 DLP Violation Detected
BLOCKED: 2 DLP rule(s) triggered in AI request

User          alice@company.com
Model         gpt-4o
Action        BLOCK
Risk Score    0.94
Violations    US Social Security Number, Generic API Key
Request ID    a1b2c3d4-...

Severity: CRITICAL | 2026-05-18 09:32:11 UTC | AI Security Framework
```
