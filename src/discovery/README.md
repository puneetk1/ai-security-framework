# AI Service Discovery

Scans your entire enterprise environment and builds a live inventory of every AI service — authorised or shadow.

## What gets discovered

| Source | What it finds |
|---|---|
| **Kubernetes** | Pods with AI env vars, Secrets with AI API keys, Services on AI ports |
| **AWS** | SageMaker endpoints, Bedrock access, Lambda functions with AI keys |
| **Azure** | Azure OpenAI accounts, Cognitive Services, ML Workspaces |
| **GCP** | Vertex AI endpoints, AI Platform models |
| **Network** | Port-probes CIDRs for Ollama, vLLM, LocalAI, OpenWebUI, LiteLLM |

## Supported providers detected

OpenAI · Anthropic · Azure OpenAI · AWS Bedrock · Google Vertex AI ·
Cohere · HuggingFace · Mistral · Ollama · LocalAI · vLLM · LiteLLM ·
OpenWebUI · Groq · Together AI · Replicate

## How it works

```
run_full_scan()
  ├── _scan_kubernetes()   — K8s API: pods, secrets, services
  ├── _scan_aws()          — boto3: SageMaker, Bedrock, Lambda
  ├── _scan_azure()        — azure-sdk: Cognitive Services, ML
  ├── _scan_gcp()          — google-cloud: Vertex AI endpoints
  └── _scan_network()      — async HTTP probes on known AI ports
           ↓
  Deduplicate → Persist to DB → Emit SIEM event → Alert on high-risk
```

## Configuration

```bash
K8S_ENABLED=true
K8S_NAMESPACES=production,staging    # empty = all namespaces

AWS_ENABLED=true
AWS_REGION=us-east-1

AZURE_ENABLED=true
AZURE_SUBSCRIPTION_ID=...

GCP_ENABLED=true
GCP_PROJECT_ID=my-project

NETWORK_SCAN_CIDRS=10.0.0.0/24,10.0.1.0/24
SCAN_INTERVAL_SECONDS=300           # how often to re-scan
```

## Triggering a scan via API

```bash
POST /api/v1/services/scan          # async background scan
GET  /api/v1/services               # view inventory
GET  /api/v1/services?risk_level=high&approved=false
```
