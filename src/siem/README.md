# SIEM & SOAR Connectors

Forwards all security events to your enterprise SIEM and optionally creates incidents in SOAR platforms.

## Event types emitted

| Event Type | Triggered by | OCSF Class |
|---|---|---|
| `dlp_violation` | Every DLP rule hit | 4007 (Data Loss Prevention) |
| `service_discovery` | Each discovery scan | 5019 (Software Inventory) |
| `iam_finding` | Each IAM over-permission | 3005 (IAM Policy Analysis) |
| `proxy_request` | Every AI API call | 4001 (Network Activity) |

All events follow **OCSF 1.0** (Open Cybersecurity Schema Framework) format.

## Supported SIEM destinations

### Elasticsearch (default)
```bash
SIEM_TYPE=elastic
ELASTIC_URL=https://your-elastic:9200
ELASTIC_INDEX=ai-security-logs
ELASTIC_API_KEY=your-key
```
Events land in daily indices: `ai-security-logs-YYYY.MM.DD`

### Splunk via HTTP Event Collector
```bash
SIEM_TYPE=splunk
SPLUNK_HEC_URL=https://splunk:8088
SPLUNK_HEC_TOKEN=your-hec-token
SPLUNK_INDEX=ai_security
```
Sourcetype: `ai:security:event`

### IBM QRadar (CEF over syslog)
```bash
SIEM_TYPE=qradar
QRADAR_HOST=10.0.1.50
QRADAR_PORT=514
```
Sends RFC 5424 syslog messages in CEF format.

### Generic syslog (TCP, RFC 5424)
```bash
SIEM_TYPE=syslog
SYSLOG_HOST=your-siem
SYSLOG_PORT=514
```

### Webhook (any SIEM/platform)
```bash
SIEM_TYPE=webhook
SIEM_WEBHOOK_URL=https://your-siem/api/events
```

### Local file (always active as fallback)
All events are also written to `/var/log/ai-security/events.jsonl` (JSONL format).

## SOAR integration

High and critical events automatically create incidents:

```bash
SOAR_ENABLED=true
SOAR_TYPE=webhook          # phantom | xsoar | webhook
SOAR_WEBHOOK_URL=https://your-soar/api/incidents
SOAR_API_KEY=...
```

Splunk Phantom and Palo Alto XSOAR have native payload formats built in.
Any other SOAR platform can be reached via the generic webhook.

## Sample Elasticsearch query

```json
GET ai-security-logs-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "term": { "class_name": "dlp_violation" } },
        { "term": { "severity": "CRITICAL" } },
        { "range": { "time_dt": { "gte": "now-24h" } } }
      ]
    }
  }
}
```
