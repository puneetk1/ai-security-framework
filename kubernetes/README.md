# Kubernetes Deployment

Raw Kubernetes manifests for deploying the AI Security Framework to any K8s cluster.
Tested on EKS, AKS, GKE, and on-premise clusters running K8s 1.26+.

## Files

| File | Purpose |
|---|---|
| `namespace.yaml` | Dedicated `ai-security` namespace with labels |
| `deployment.yaml` | Deployments for API, LiteLLM, Postgres (StatefulSet), Redis |
| `service.yaml` | ClusterIP services + NGINX Ingress |
| `rbac.yaml` | Least-privilege ServiceAccount, ClusterRole, NetworkPolicy |
| `configmap.yaml` | ConfigMaps + Secret templates |

## Deploy

```bash
# 1. Fill in secrets — edit configmap.yaml Secret stringData fields
#    OR use External Secrets Operator / Vault Agent Injector

# 2. Apply in order
kubectl apply -f namespace.yaml
kubectl apply -f rbac.yaml
kubectl apply -f configmap.yaml
kubectl apply -f deployment.yaml
kubectl apply -f service.yaml

# 3. Verify
kubectl get pods -n ai-security
kubectl rollout status deployment/ai-security-api -n ai-security
```

## Secret management (production)

Never put real secrets in `configmap.yaml`. Use one of:

**External Secrets Operator (recommended):**
```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: ai-security-secrets
  namespace: ai-security
spec:
  secretStoreRef:
    name: vault-backend        # or aws-secrets-manager, azure-kv, etc.
    kind: ClusterSecretStore
  target:
    name: ai-security-secrets
  data:
    - secretKey: database-url
      remoteRef:
        key: ai-security/database-url
```

**AWS Secrets Manager:**
```bash
aws secretsmanager create-secret --name ai-security/prod \
  --secret-string '{"database-url":"postgresql://...","litellm-master-key":"sk-..."}'
```

## RBAC — what the framework can access

The `ai-security-sa` ServiceAccount has a **read-only** ClusterRole:

| Resource | Verbs | Purpose |
|---|---|---|
| pods | get, list, watch | Find AI env vars in workloads |
| secrets | **list only** | Detect AI key names (never reads values) |
| services | get, list, watch | Probe AI service ports |
| namespaces | get, list | Enumerate namespaces to scan |
| clusterroles/bindings | get, list, watch | IAM over-permission analysis |

The framework deliberately uses `list` (not `get`) for secrets so it sees key names but never decrypts secret values.

## Ingress

Update `service.yaml` Ingress with your actual domain:

```yaml
spec:
  rules:
    - host: ai-security.your-domain.com   # ← change this
    - host: ai-proxy.your-domain.com      # ← change this
```

TLS is provisioned automatically via cert-manager + Let's Encrypt.
Install cert-manager if not present: `helm install cert-manager jetstack/cert-manager --set installCRDs=true`

## Scaling

```bash
# Scale API horizontally
kubectl scale deployment ai-security-api --replicas=4 -n ai-security

# Scale LiteLLM proxy
kubectl scale deployment litellm-proxy --replicas=4 -n ai-security
```

PodAntiAffinity ensures replicas spread across nodes.
