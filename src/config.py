"""
Central configuration for the AI Security Framework.
All settings driven by environment variables for cloud-agnostic deployment.
"""
import os
from typing import Optional, List
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    # ─── Core ────────────────────────────────────────────────────────────────
    app_name: str = "AI Security Framework"
    app_version: str = "1.0.0"
    environment: str = Field(default="production", env="ENVIRONMENT")
    debug: bool = Field(default=False, env="DEBUG")
    secret_key: str = Field(default="change-me-in-prod", env="SECRET_KEY")

    # ─── API Server ───────────────────────────────────────────────────────────
    api_host: str = Field(default="0.0.0.0", env="API_HOST")
    api_port: int = Field(default=8080, env="API_PORT")
    api_workers: int = Field(default=4, env="API_WORKERS")

    # ─── LiteLLM Proxy ───────────────────────────────────────────────────────
    litellm_proxy_host: str = Field(default="0.0.0.0", env="LITELLM_PROXY_HOST")
    litellm_proxy_port: int = Field(default=4000, env="LITELLM_PROXY_PORT")
    litellm_master_key: str = Field(default="sk-master-key-change-me", env="LITELLM_MASTER_KEY")
    litellm_config_path: str = Field(default="/app/configs/litellm_config.yaml", env="LITELLM_CONFIG_PATH")

    # ─── Database ─────────────────────────────────────────────────────────────
    database_url: str = Field(
        default="postgresql://aisec:aisec@postgres:5432/aisec",
        env="DATABASE_URL"
    )
    redis_url: str = Field(default="redis://redis:6379/0", env="REDIS_URL")

    # ─── Service Discovery ────────────────────────────────────────────────────
    scan_interval_seconds: int = Field(default=300, env="SCAN_INTERVAL_SECONDS")
    k8s_enabled: bool = Field(default=True, env="K8S_ENABLED")
    k8s_namespaces: str = Field(default="", env="K8S_NAMESPACES")  # comma-sep, empty=all
    aws_enabled: bool = Field(default=False, env="AWS_ENABLED")
    aws_region: str = Field(default="us-east-1", env="AWS_REGION")
    azure_enabled: bool = Field(default=False, env="AZURE_ENABLED")
    azure_subscription_id: str = Field(default="", env="AZURE_SUBSCRIPTION_ID")
    gcp_enabled: bool = Field(default=False, env="GCP_ENABLED")
    gcp_project_id: str = Field(default="", env="GCP_PROJECT_ID")
    network_scan_cidrs: str = Field(default="", env="NETWORK_SCAN_CIDRS")  # comma-sep CIDRs

    # ─── DLP ──────────────────────────────────────────────────────────────────
    dlp_enabled: bool = Field(default=True, env="DLP_ENABLED")
    dlp_block_on_violation: bool = Field(default=True, env="DLP_BLOCK_ON_VIOLATION")
    dlp_alert_threshold: str = Field(default="medium", env="DLP_ALERT_THRESHOLD")  # low|medium|high|critical
    dlp_custom_patterns_path: str = Field(default="/app/configs/dlp_patterns.yaml", env="DLP_PATTERNS_PATH")
    presidio_enabled: bool = Field(default=True, env="PRESIDIO_ENABLED")

    # ─── Identity & Access ────────────────────────────────────────────────────
    iam_scan_enabled: bool = Field(default=True, env="IAM_SCAN_ENABLED")
    iam_scan_interval_seconds: int = Field(default=3600, env="IAM_SCAN_INTERVAL_SECONDS")
    overpermission_risk_threshold: float = Field(default=0.6, env="OVERPERMISSION_RISK_THRESHOLD")

    # ─── SIEM Integration ────────────────────────────────────────────────────
    siem_type: str = Field(default="elastic", env="SIEM_TYPE")  # elastic|splunk|qradar|syslog|webhook
    elastic_url: str = Field(default="", env="ELASTIC_URL")
    elastic_index: str = Field(default="ai-security-logs", env="ELASTIC_INDEX")
    elastic_api_key: str = Field(default="", env="ELASTIC_API_KEY")
    splunk_hec_url: str = Field(default="", env="SPLUNK_HEC_URL")
    splunk_hec_token: str = Field(default="", env="SPLUNK_HEC_TOKEN")
    splunk_index: str = Field(default="ai_security", env="SPLUNK_INDEX")
    qradar_host: str = Field(default="", env="QRADAR_HOST")
    qradar_port: int = Field(default=514, env="QRADAR_PORT")
    syslog_host: str = Field(default="", env="SYSLOG_HOST")
    syslog_port: int = Field(default=514, env="SYSLOG_PORT")
    siem_webhook_url: str = Field(default="", env="SIEM_WEBHOOK_URL")

    # ─── SOAR Integration ────────────────────────────────────────────────────
    soar_enabled: bool = Field(default=False, env="SOAR_ENABLED")
    soar_type: str = Field(default="webhook", env="SOAR_TYPE")  # phantom|xsoar|webhook
    soar_webhook_url: str = Field(default="", env="SOAR_WEBHOOK_URL")
    soar_api_key: str = Field(default="", env="SOAR_API_KEY")

    # ─── Notifications ───────────────────────────────────────────────────────
    slack_webhook_url: str = Field(default="", env="SLACK_WEBHOOK_URL")
    slack_channel: str = Field(default="#ai-security-alerts", env="SLACK_CHANNEL")
    pagerduty_routing_key: str = Field(default="", env="PAGERDUTY_ROUTING_KEY")
    email_smtp_host: str = Field(default="", env="EMAIL_SMTP_HOST")
    email_smtp_port: int = Field(default=587, env="EMAIL_SMTP_PORT")
    email_smtp_user: str = Field(default="", env="EMAIL_SMTP_USER")
    email_smtp_password: str = Field(default="", env="EMAIL_SMTP_PASSWORD")
    email_from: str = Field(default="ai-security@company.com", env="EMAIL_FROM")
    email_to: str = Field(default="", env="EMAIL_TO")  # comma-sep
    teams_webhook_url: str = Field(default="", env="TEAMS_WEBHOOK_URL")

    # ─── Alert Levels ─────────────────────────────────────────────────────────
    alert_min_severity: str = Field(default="medium", env="ALERT_MIN_SEVERITY")  # low|medium|high|critical

    # ─── Observability ───────────────────────────────────────────────────────
    otel_enabled: bool = Field(default=True, env="OTEL_ENABLED")
    otel_endpoint: str = Field(default="", env="OTEL_ENDPOINT")
    prometheus_enabled: bool = Field(default=True, env="PROMETHEUS_ENABLED")
    prometheus_port: int = Field(default=9090, env="PROMETHEUS_PORT")

    @property
    def k8s_namespace_list(self) -> List[str]:
        return [n.strip() for n in self.k8s_namespaces.split(",") if n.strip()]

    @property
    def network_scan_cidr_list(self) -> List[str]:
        return [c.strip() for c in self.network_scan_cidrs.split(",") if c.strip()]

    @property
    def email_to_list(self) -> List[str]:
        return [e.strip() for e in self.email_to.split(",") if e.strip()]

    class Config:
        env_file = ".env"
        case_sensitive = False


settings = Settings()
