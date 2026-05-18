# IAM Analyzer — Identity & Over-Permission Detection

Scans IAM policies, service accounts, and API keys across all cloud providers.
Flags over-privileged identities and provides ready-to-run remediation.

## What gets flagged

### AWS
| Finding | Risk | Why |
|---|---|---|
| `AdministratorAccess` policy attached | Critical | Full AWS access for an AI service |
| `iam:*` or `*` actions | Critical | Allows privilege escalation |
| `s3:*` (unscoped) | High | Broad S3 access exposes all buckets |
| API key older than 90 days | High/Medium | Stale credentials, rotation policy violation |
| `bedrock:*` | High | All Bedrock actions when only invoke is needed |

### Azure
| Finding | Risk | Why |
|---|---|---|
| `Owner` or `Contributor` role | Critical | Grants full management plane access |
| `Microsoft.Authorization/*/Write` | Critical | Can escalate own privileges |
| `Microsoft.CognitiveServices/*` | High | Unrestricted AI service management |

### GCP
| Finding | Risk | Why |
|---|---|---|
| `roles/owner` or `roles/editor` | Critical | Full project access |
| `iam.serviceAccounts.actAs` | Critical | Can impersonate any service account |
| `roles/aiplatform.admin` | High | Full Vertex AI administration |
| `roles/secretmanager.secretAccessor` | High | Can read all secrets |

### Kubernetes
| Finding | Risk | Why |
|---|---|---|
| `cluster-admin` ClusterRoleBinding | Critical | Full cluster access for AI pod |
| `automountServiceAccountToken: true` | Medium | K8s API token exposed to AI workload |
| Wildcard verbs (`*`) on any resource | Critical | Over-broad RBAC |

## Remediation output

Every finding includes three remediation formats:

```json
{
  "remediation_steps": [
    "1. Remove the 'AdministratorAccess' policy",
    "2. Create a custom policy with only bedrock:InvokeModel",
    "3. Validate with IAM Access Analyzer"
  ],
  "remediation_cli": "aws iam detach-role-policy --role-name my-ai-role --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
  "remediation_terraform": "resource \"aws_iam_policy\" \"bedrock_invoke_only\" { ... }"
}
```

## API

```bash
POST /api/v1/iam/scan                       # trigger scan (async)
GET  /api/v1/iam/findings                   # list findings
GET  /api/v1/iam/findings?risk_level=critical
GET  /api/v1/iam/findings?cloud_provider=aws
PATCH /api/v1/iam/findings/{id}/resolve     # mark as remediated
```

## Configuration

```bash
IAM_SCAN_ENABLED=true
IAM_SCAN_INTERVAL_SECONDS=3600     # re-scan every hour
OVERPERMISSION_RISK_THRESHOLD=0.6  # risk score threshold (0.0–1.0)
```
