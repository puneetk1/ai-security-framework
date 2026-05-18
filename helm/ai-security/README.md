# Helm Chart — ai-security

Helm chart for deploying the full AI Security Framework stack.
Bundles PostgreSQL and Redis as sub-charts (Bitnami).

## Prerequisites

```bash
helm repo add bitnami https://charts.bitnami.com/bitnami
helm dependency update ./helm/ai-security
```

## Install

```bash
helm upgrade --install ai-security ./helm/ai-security \
  --namespace ai-security \
  --create-namespace \
  --set secrets.openaiApiKey="sk-..." \
  --set secrets.anthropicApiKey="sk-ant-..." \
  --set siem.type=elastic \
  --set siem.elasticUrl="https://your-elastic:9200" \
  --set notifications.slack.webhookUrl="https://hooks.slack.com/..." \
  --wait
```

## Key values

```yaml
# Replicas
replicaCount: 2
litellm.replicaCount: 2

# DLP
config.dlpEnabled: true
config.dlpBlockOnViolation: true
config.dlpAlertThreshold: medium    # low | medium | high | critical

# SIEM
siem.type: elastic                  # elastic | splunk | qradar | syslog | webhook
siem.elasticUrl: ""
siem.splunkHecUrl: ""

# SOAR
soar.enabled: false
soar.webhookUrl: ""

# Notifications
notifications.slack.webhookUrl: ""
notifications.pagerduty.routingKey: ""
notifications.email.smtpHost: ""
notifications.email.to: ""

# Cloud discovery
config.k8sEnabled: true
config.awsEnabled: false
config.azureEnabled: false
config.gcpEnabled: false
```

## Using with external secrets

Disable the built-in secret creation and provide your own:

```bash
helm upgrade --install ai-security ./helm/ai-security \
  --set createSecrets=false          # don't create secrets from values
```

Then create the secrets manually or via External Secrets Operator before deploying.

## Upgrade

```bash
helm upgrade ai-security ./helm/ai-security \
  --namespace ai-security \
  --reuse-values \
  --set image.tag="1.1.0"
```

## Uninstall

```bash
helm uninstall ai-security -n ai-security
kubectl delete namespace ai-security  # also removes PVCs
```
