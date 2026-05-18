# Enterprise AI Security Framework

A comprehensive, cloud-agnostic security layer for all AI services in your enterprise.
100% open source. No proprietary licenses.

Please feel free to Provide your feedback at Puneet.kumar@secbytes.com.au 

---

## What It Does

| Capability | Details |
|---|---|
| **AI Service Discovery** | Auto-discovers AI APIs, models, keys in K8s, AWS, Azure, GCP, and network |
| **DLP / Symantec Layer** | Inspects every prompt and response; blocks/redacts PII, secrets, PHI |
| **AI Proxy (LiteLLM)** | All AI traffic routed through a single audited gateway |
| **IAM / Over-permission** | Scans roles, service accounts, API keys; generates remediation commands |
| **SIEM Integration** | Ships OCSF events to Elastic, Splunk, QRadar, syslog, or any webhook |
| **SOAR Integration** | Creates incidents in Phantom, XSOAR, or webhook-based SOAR |
| **Alerting** | Slack, Microsoft Teams, Email, PagerDuty |
| **Observability** | Prometheus metrics, OpenTelemetry traces, Grafana dashboards |
| **Prompt Injection Detection** | Blocks jailbreaks and prompt injection attempts |

---

## Architecture

```
Enterprise Users / Applications
         │
         ▼
┌────────────────────┐
│  AI Security API   │  ◄── Management Dashboard / REST API
│  (FastAPI :8080)   │      DLP inspection of prompts + responses
│                    │      Rate limiting, auth, audit logging
└────────┬───────────┘
         │ (sanitized request)
         ▼
┌────────────────────┐
│  LiteLLM Proxy     │  ◄── AI Gateway (routes to any provider)
│  (:4000)           │      Budget controls, model routing, fallbacks
└────────┬───────────┘
         │
    ┌────┴──────────────────────────────────┐
    │                                       │
    ▼           ▼           ▼           ▼   │
OpenAI    Anthropic    Azure OAI    Bedrock  │
 Vertex    Mistral      Groq       Ollama    │
 vLLM    HuggingFace  Together    LocalAI    │
    │                                       │
    └────────────────────────────────────────┘
         │
         ▼
┌────────────────────────────────────────────┐
│              Background Workers            │
│  • Discovery Scanner (K8s/AWS/Azure/GCP)  │
│  • IAM Analyzer (over-permission check)   │
│  • Scheduled every 5 min / 1 hour         │
└────────┬───────────────────────────────────┘
         │
    ┌────┴──────────────────────────────────┐
    │                                       │
    ▼                                       ▼
┌─────────────┐                   ┌────────────────────┐
│ SIEM Router │                   │   Alert Manager    │
│ Elastic     │                   │   Slack / Teams    │
│ Splunk      │                   │   Email            │
│ QRadar      │                   │   PagerDuty        │
│ Syslog      │                   └────────────────────┘
│ Webhook     │
└─────────────┘
         │
         ▼
┌─────────────┐
│ SOAR        │
│ Phantom     │
│ XSOAR       │
│ Webhook     │
└─────────────┘
```

---

## Quick Start

### Option 1 — Docker Compose (recommended for dev/evaluation)

```bash
# 1. Clone and configure
git clone https://github.com/your-org/ai-security-framework
cd ai-security-framework
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD, REDIS_PASSWORD, LITELLM_MASTER_KEY,
#            and any AI provider keys you want to use

# 2. Deploy
chmod +x scripts/deploy.sh
./scripts/deploy.sh docker

# 3. Verify
curl http://localhost:8080/health
curl http://localhost:8080/api/v1/dashboard

# Optional: include Elasticsearch + Kibana SIEM backend
docker compose --profile siem up -d
```

**Services after deploy:**

| Service | URL | Purpose |
|---|---|---|
| AI Security API | http://localhost:8080 | Management API |
| API Docs (Swagger) | http://localhost:8080/docs | Interactive API docs |
| LiteLLM Proxy | http://localhost:4000 | AI Gateway |
| Grafana | http://localhost:3001 | Dashboards |
| Prometheus | http://localhost:9091 | Metrics |
| Kibana (optional) | http://localhost:5601 | SIEM logs |

---

### Option 2 — Kubernetes (raw manifests)

```bash
# 1. Build and push image
docker build -t your-registry.io/ai-security-framework:latest .
docker push your-registry.io/ai-security-framework:latest

# 2. Configure secrets
# Edit kubernetes/configmap.yaml — fill in the Secret stringData values
# In production: use Vault, AWS Secrets Manager, or External Secrets Operator

# 3. Deploy
kubectl apply -f kubernetes/namespace.yaml
kubectl apply -f kubernetes/rbac.yaml
kubectl apply -f kubernetes/configmap.yaml
kubectl apply -f kubernetes/deployment.yaml
kubectl apply -f kubernetes/service.yaml

# 4. Port-forward to test
kubectl port-forward svc/ai-security-api 8080:8080 -n ai-security
```

---

### Option 3 — Helm Chart

```bash
# Add bitnami for postgres/redis sub-charts
helm repo add bitnami https://charts.bitnami.com/bitnami

# Install
helm dependency update ./helm/ai-security
helm upgrade --install ai-security ./helm/ai-security \
  --namespace ai-security \
  --create-namespace \
  --set secrets.openaiApiKey="sk-..." \
  --set secrets.anthropicApiKey="sk-ant-..." \
  --set siem.type=elastic \
  --set siem.elasticUrl=http://your-elastic:9200 \
  --set notifications.slack.webhookUrl=https://hooks.slack.com/... \
  --wait
```

---

## Step-by-Step Configuration Guide

### Step 1 — AI Provider Keys

Set only the providers you use in `.env`:

```bash
OPENAI_API_KEY=sk-...
ANTHROPIC_API_KEY=sk-ant-...
# ... etc.
```

### Step 2 — SIEM Integration

**Elasticsearch:**
```bash
SIEM_TYPE=elastic
ELASTIC_URL=https://your-elastic:9200
ELASTIC_API_KEY=your-api-key
ELASTIC_INDEX=ai-security-logs
```

**Splunk:**
```bash
SIEM_TYPE=splunk
SPLUNK_HEC_URL=https://splunk:8088
SPLUNK_HEC_TOKEN=your-hec-token
SPLUNK_INDEX=ai_security
```

**QRadar / any syslog (CEF format):**
```bash
SIEM_TYPE=qradar
QRADAR_HOST=10.0.1.50
QRADAR_PORT=514
```

**Any SOAR via webhook:**
```bash
SOAR_ENABLED=true
SOAR_TYPE=webhook
SOAR_WEBHOOK_URL=https://your-soar/api/incidents
SOAR_API_KEY=...
```

### Step 3 — Notifications

```bash
# Slack
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
SLACK_CHANNEL=#ai-security-alerts

# Teams
TEAMS_WEBHOOK_URL=https://outlook.office.com/webhook/...

# PagerDuty
PAGERDUTY_ROUTING_KEY=your-routing-key

# Email
EMAIL_SMTP_HOST=smtp.company.com
EMAIL_SMTP_USER=alerts@company.com
EMAIL_SMTP_PASSWORD=...
EMAIL_TO=security@company.com,soc@company.com
```

### Step 4 — Cloud Discovery

```bash
# AWS (uses standard AWS credential chain)
AWS_ENABLED=true
AWS_REGION=us-east-1

# Azure (uses DefaultAzureCredential)
AZURE_ENABLED=true
AZURE_SUBSCRIPTION_ID=...

# GCP (uses Application Default Credentials)
GCP_ENABLED=true
GCP_PROJECT_ID=my-project

# K8s (auto-detects in-cluster or kubeconfig)
K8S_ENABLED=true
K8S_NAMESPACES=production,staging  # empty = all namespaces

# Network (port-scan internal ranges)
NETWORK_SCAN_CIDRS=10.0.0.0/24,10.0.1.0/24
```

### Step 5 — DLP Tuning

Add custom patterns in `configs/dlp_patterns.yaml`:

```yaml
- id: "MY_CUSTOM_PATTERN"
  name: "My Custom Secret Pattern"
  category: "confidential"
  pattern: "MY_SECRET_PREFIX-[A-Z0-9]{20}"
  severity: "critical"
  action: "block"   # allow | redact | alert | block
  confidence: 0.95
```

---

## API Reference

### Core Endpoints

```
GET  /health                     Health check
GET  /api/v1/dashboard           Security dashboard stats
GET  /api/v1/info                Framework capabilities

# AI Service Inventory
GET  /api/v1/services            List all discovered AI services
POST /api/v1/services/scan       Trigger discovery scan
PATCH /api/v1/services/{id}/approve  Approve a service

# DLP
GET  /api/v1/dlp/events          DLP violation log
POST /api/v1/dlp/test            Test text against DLP rules
GET  /api/v1/dlp/rules           List all active rules
POST /api/v1/dlp/rules/reload    Reload custom patterns

# IAM
GET  /api/v1/iam/findings        List IAM over-permission findings
POST /api/v1/iam/scan            Trigger IAM analysis
PATCH /api/v1/iam/findings/{id}/resolve  Mark resolved

# Proxy
GET  /api/v1/proxy/stats         AI proxy usage statistics

# Metrics
GET  /metrics                    Prometheus metrics
```

### Using the AI Proxy

Point your apps at the AI Security Framework instead of the AI provider directly:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://ai-security-api:8080/v1",  # <- AI Security Framework
    api_key="your-user-api-key"
)

response = client.chat.completions.create(
    model="gpt-4o",  # or any model configured in litellm_config.yaml
    messages=[{"role": "user", "content": "Hello"}]
)
```

All traffic is automatically:
- DLP-scanned (PII/secrets/injection detection)
- Logged to SIEM
- Rate-limited per user
- Routed through LiteLLM

---

## DLP Rules — Built-in Coverage

| Category | Rules |
|---|---|
| **Financial** | Visa, Mastercard, Amex, IBAN, account numbers, SWIFT/BIC |
| **PII** | Email, phone (US), SSN, passport, driver's license, DOB |
| **PHI** | Medical record numbers |
| **Secrets** | OpenAI/Anthropic/AWS keys, GitHub/Slack/Stripe tokens, private keys, DB connection strings |
| **Infrastructure** | Internal IPs, internal hostnames |
| **AI Attacks** | Prompt injection, jailbreak attempts, data exfiltration commands |

---

## IAM Analysis — What Gets Flagged

| Provider | Flagged Permissions |
|---|---|
| **AWS** | `AdministratorAccess`, `iam:*`, `s3:*` (unscoped), expired API keys (>90 days) |
| **Azure** | `Owner`, `Contributor` roles on AI resources |
| **GCP** | `roles/owner`, `roles/editor`, `iam.serviceAccounts.actAs` |
| **Kubernetes** | `cluster-admin` bindings, auto-mounted service account tokens |

Every finding includes:
- Risk level (low/medium/high/critical) and score
- Plain-English explanation
- Step-by-step remediation instructions
- Ready-to-run CLI command
- Terraform snippet (where applicable)

---

## Open Source Licenses

| Component | License |
|---|---|
| FastAPI | MIT |
| LiteLLM | MIT |
| Presidio (Microsoft) | MIT |
| SQLAlchemy | MIT |
| APScheduler | MIT |
| Prometheus Client | Apache 2.0 |
| PostgreSQL | PostgreSQL License |
| Redis | BSD 3-Clause |
| Elasticsearch OSS | Elastic License 2.0 / SSPL |
| Grafana OSS | AGPL-3.0 |
| Kubernetes client | Apache 2.0 |
| boto3 (AWS) | Apache 2.0 |
| azure-sdk | MIT |
| google-cloud | Apache 2.0 |

All components are open source with permissive or copyleft licenses.
No proprietary runtime dependencies.

---

## File Structure

```
ai-security-framework/
├── src/
│   ├── main.py                  # FastAPI app + scheduler entrypoint
│   ├── config.py                # All settings (env-var driven)
│   ├── models.py                # ORM + Pydantic schemas
│   ├── discovery/
│   │   └── scanner.py           # K8s, AWS, Azure, GCP, network discovery
│   ├── dlp/
│   │   └── engine.py            # DLP inspection engine + Presidio
│   ├── identity/
│   │   └── analyzer.py          # IAM over-permission analysis + remediation
│   ├── proxy/
│   │   └── middleware.py        # AI request interception + LiteLLM forwarding
│   ├── siem/
│   │   └── connectors.py        # Elastic, Splunk, QRadar, syslog, webhook
│   ├── notifications/
│   │   └── alerts.py            # Slack, Teams, Email, PagerDuty
│   └── api/
│       └── routes.py            # REST API endpoints
├── configs/
│   ├── litellm_config.yaml      # LiteLLM model + routing config
│   ├── dlp_patterns.yaml        # Custom DLP patterns
│   └── prometheus.yml           # Prometheus scrape config
├── kubernetes/                  # Raw K8s manifests
│   ├── namespace.yaml
│   ├── deployment.yaml          # API, LiteLLM, Postgres, Redis
│   ├── service.yaml             # Services + Ingress
│   ├── rbac.yaml                # ServiceAccount + least-privilege RBAC
│   └── configmap.yaml           # ConfigMaps + Secret templates
├── helm/ai-security/            # Helm chart
│   ├── Chart.yaml
│   └── values.yaml
├── scripts/
│   ├── deploy.sh                # One-command deploy (docker/k8s/helm)
│   └── init.sql                 # DB initialization
├── docker-compose.yml           # Full local stack
├── Dockerfile                   # Multi-stage production image
├── requirements.txt
└── .env.example
```
