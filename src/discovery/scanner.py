"""
AI Service Discovery Engine
Scans Kubernetes, cloud providers, and network ranges for AI services.
Maintains an inventory of all discovered AI endpoints and APIs.
"""
import asyncio
import ipaddress
import json
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set
from uuid import uuid4

import aiohttp
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import AIService, ScanResult
from src.config import settings

logger = logging.getLogger(__name__)

# ─── Known AI Provider Patterns ───────────────────────────────────────────────
AI_PROVIDER_SIGNATURES = {
    "openai": {
        "domains": ["api.openai.com", "openai.azure.com"],
        "headers": ["openai-organization", "x-request-id"],
        "env_vars": ["OPENAI_API_KEY", "OPENAI_ORG_ID"],
        "ports": [443],
        "risk_level": "high",
    },
    "anthropic": {
        "domains": ["api.anthropic.com"],
        "headers": ["anthropic-version", "x-api-key"],
        "env_vars": ["ANTHROPIC_API_KEY"],
        "ports": [443],
        "risk_level": "high",
    },
    "cohere": {
        "domains": ["api.cohere.ai", "api.cohere.com"],
        "headers": ["x-client-name"],
        "env_vars": ["COHERE_API_KEY"],
        "ports": [443],
        "risk_level": "high",
    },
    "huggingface": {
        "domains": ["api-inference.huggingface.co", "huggingface.co"],
        "headers": ["x-compute-type"],
        "env_vars": ["HUGGINGFACE_API_KEY", "HF_TOKEN"],
        "ports": [443],
        "risk_level": "medium",
    },
    "google_vertex": {
        "domains": ["aiplatform.googleapis.com", "generativelanguage.googleapis.com"],
        "headers": ["x-goog-api-key"],
        "env_vars": ["GOOGLE_API_KEY", "VERTEX_AI_KEY"],
        "ports": [443],
        "risk_level": "high",
    },
    "azure_openai": {
        "domains": ["openai.azure.com"],
        "headers": ["api-key", "ms-azure-ai-errorcode"],
        "env_vars": ["AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT"],
        "ports": [443],
        "risk_level": "high",
    },
    "aws_bedrock": {
        "domains": ["bedrock.amazonaws.com", "bedrock-runtime.amazonaws.com"],
        "headers": ["x-amzn-requestid"],
        "env_vars": ["AWS_BEDROCK_REGION"],
        "ports": [443],
        "risk_level": "high",
    },
    "mistral": {
        "domains": ["api.mistral.ai"],
        "headers": [],
        "env_vars": ["MISTRAL_API_KEY"],
        "ports": [443],
        "risk_level": "medium",
    },
    "ollama": {
        "domains": [],
        "headers": [],
        "env_vars": [],
        "ports": [11434],
        "risk_level": "medium",
        "path_probe": "/api/tags",
    },
    "localai": {
        "domains": [],
        "headers": [],
        "env_vars": [],
        "ports": [8080, 8000],
        "risk_level": "medium",
        "path_probe": "/v1/models",
    },
    "litellm": {
        "domains": [],
        "headers": ["x-litellm-version"],
        "env_vars": [],
        "ports": [4000, 8000],
        "risk_level": "low",
        "path_probe": "/health",
    },
    "vllm": {
        "domains": [],
        "headers": [],
        "env_vars": [],
        "ports": [8000],
        "risk_level": "medium",
        "path_probe": "/v1/models",
    },
    "openwebui": {
        "domains": [],
        "headers": [],
        "env_vars": [],
        "ports": [3000, 8080],
        "risk_level": "medium",
        "path_probe": "/api/version",
    },
}

AI_ENV_VAR_PATTERNS = [
    re.compile(r"(OPENAI|ANTHROPIC|COHERE|MISTRAL|HUGGINGFACE|HF_TOKEN|"
               r"GEMINI|VERTEX|BEDROCK|TOGETHER|GROQ|PERPLEXITY|"
               r"REPLICATE|FIREWORKS|AI21|ALEPH_ALPHA).*KEY", re.IGNORECASE),
    re.compile(r".*_API_KEY$", re.IGNORECASE),
    re.compile(r".*_LLM_.*", re.IGNORECASE),
]

SHADOW_AI_BROWSER_PATTERNS = [
    "chatgpt.com", "claude.ai", "bard.google.com", "gemini.google.com",
    "copilot.microsoft.com", "chat.mistral.ai", "perplexity.ai",
    "poe.com", "character.ai", "replicate.com",
]


class AIServiceScanner:
    """Discovers all AI services in the enterprise environment."""

    def __init__(self, db: AsyncSession):
        self.db = db
        self._discovered: Dict[str, dict] = {}

    async def run_full_scan(self) -> ScanResult:
        """Execute all discovery methods concurrently."""
        scan_id = str(uuid4())
        started_at = datetime.now(timezone.utc)
        logger.info(f"Starting full AI service scan [{scan_id}]")

        tasks = []
        if settings.k8s_enabled:
            tasks.append(self._scan_kubernetes())
        if settings.aws_enabled:
            tasks.append(self._scan_aws())
        if settings.azure_enabled:
            tasks.append(self._scan_azure())
        if settings.gcp_enabled:
            tasks.append(self._scan_gcp())
        if settings.network_scan_cidr_list:
            tasks.append(self._scan_network())

        results = await asyncio.gather(*tasks, return_exceptions=True)

        services = []
        for result in results:
            if isinstance(result, Exception):
                logger.error(f"Scan task failed: {result}")
            elif isinstance(result, list):
                services.extend(result)

        # Deduplicate by endpoint
        seen_endpoints: Set[str] = set()
        unique_services = []
        for svc in services:
            key = f"{svc.get('endpoint', '')}-{svc.get('provider', '')}"
            if key not in seen_endpoints:
                seen_endpoints.add(key)
                unique_services.append(svc)

        await self._persist_services(unique_services)

        scan_result = ScanResult(
            scan_id=scan_id,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            services_found=len(unique_services),
            services=unique_services,
        )

        logger.info(f"Scan [{scan_id}] complete: {len(unique_services)} AI services found")
        return scan_result

    async def _scan_kubernetes(self) -> List[dict]:
        """Scan Kubernetes for AI-related workloads, services, and secrets."""
        services = []
        try:
            from kubernetes import client as k8s_client, config as k8s_config

            try:
                k8s_config.load_incluster_config()
            except k8s_config.ConfigException:
                k8s_config.load_kube_config()

            v1 = k8s_client.CoreV1Api()
            apps_v1 = k8s_client.AppsV1Api()

            namespaces = settings.k8s_namespace_list
            if not namespaces:
                ns_list = v1.list_namespace()
                namespaces = [ns.metadata.name for ns in ns_list.items]

            for ns in namespaces:
                # Scan pods for AI env vars
                pods = v1.list_namespaced_pod(namespace=ns)
                for pod in pods.items:
                    ai_vars = self._extract_ai_env_vars(pod)
                    if ai_vars:
                        services.append({
                            "id": str(uuid4()),
                            "provider": self._infer_provider_from_vars(ai_vars),
                            "service_type": "kubernetes_workload",
                            "resource_name": pod.metadata.name,
                            "namespace": ns,
                            "endpoint": None,
                            "env_vars_detected": ai_vars,
                            "risk_level": "high",
                            "discovered_by": "k8s_pod_scan",
                            "discovered_at": datetime.now(timezone.utc).isoformat(),
                            "metadata": {
                                "pod_name": pod.metadata.name,
                                "namespace": ns,
                                "labels": pod.metadata.labels or {},
                            },
                        })

                # Scan secrets for AI API keys
                try:
                    secrets = v1.list_namespaced_secret(namespace=ns)
                    for secret in secrets.items:
                        ai_secrets = self._extract_ai_secrets(secret)
                        if ai_secrets:
                            services.append({
                                "id": str(uuid4()),
                                "provider": self._infer_provider_from_vars(ai_secrets),
                                "service_type": "kubernetes_secret",
                                "resource_name": secret.metadata.name,
                                "namespace": ns,
                                "endpoint": None,
                                "env_vars_detected": ai_secrets,
                                "risk_level": "critical",
                                "discovered_by": "k8s_secret_scan",
                                "discovered_at": datetime.now(timezone.utc).isoformat(),
                                "metadata": {
                                    "secret_name": secret.metadata.name,
                                    "namespace": ns,
                                },
                            })
                except Exception as e:
                    logger.warning(f"Cannot read secrets in {ns}: {e}")

                # Scan K8s services for AI ports
                k8s_services = v1.list_namespaced_service(namespace=ns)
                for svc in k8s_services.items:
                    cluster_ip = svc.spec.cluster_ip
                    for port in (svc.spec.ports or []):
                        detected = await self._probe_http_endpoint(
                            f"http://{cluster_ip}:{port.port}"
                        )
                        if detected:
                            detected.update({
                                "service_type": "kubernetes_service",
                                "resource_name": svc.metadata.name,
                                "namespace": ns,
                                "discovered_by": "k8s_service_probe",
                                "metadata": {
                                    "k8s_service": svc.metadata.name,
                                    "namespace": ns,
                                    "port": port.port,
                                },
                            })
                            services.append(detected)

            logger.info(f"K8s scan: found {len(services)} AI service indicators")
        except ImportError:
            logger.warning("kubernetes package not installed; skipping K8s scan")
        except Exception as e:
            logger.error(f"K8s scan error: {e}")

        return services

    async def _scan_aws(self) -> List[dict]:
        """Scan AWS for Bedrock, SageMaker, and AI-related resources."""
        services = []
        try:
            import boto3
            session = boto3.Session(region_name=settings.aws_region)

            # SageMaker endpoints
            sm = session.client("sagemaker")
            paginator = sm.get_paginator("list_endpoints")
            for page in paginator.paginate(StatusEquals="InService"):
                for ep in page["Endpoints"]:
                    services.append({
                        "id": str(uuid4()),
                        "provider": "aws_sagemaker",
                        "service_type": "sagemaker_endpoint",
                        "resource_name": ep["EndpointName"],
                        "endpoint": f"https://runtime.sagemaker.{settings.aws_region}.amazonaws.com/endpoints/{ep['EndpointName']}/invocations",
                        "risk_level": "high",
                        "discovered_by": "aws_sagemaker_scan",
                        "discovered_at": datetime.now(timezone.utc).isoformat(),
                        "metadata": {"status": ep["EndpointStatus"], "created": str(ep.get("CreationTime", ""))},
                    })

            # Bedrock (check if region has access)
            try:
                bedrock = session.client("bedrock")
                models = bedrock.list_foundation_models()
                if models.get("modelSummaries"):
                    services.append({
                        "id": str(uuid4()),
                        "provider": "aws_bedrock",
                        "service_type": "bedrock_api",
                        "resource_name": f"bedrock-{settings.aws_region}",
                        "endpoint": f"https://bedrock-runtime.{settings.aws_region}.amazonaws.com",
                        "risk_level": "high",
                        "discovered_by": "aws_bedrock_scan",
                        "discovered_at": datetime.now(timezone.utc).isoformat(),
                        "metadata": {"region": settings.aws_region, "models_available": len(models["modelSummaries"])},
                    })
            except Exception:
                pass

            # Lambda functions with AI env vars
            lm = session.client("lambda")
            paginator = lm.get_paginator("list_functions")
            for page in paginator.paginate():
                for fn in page["Functions"]:
                    env = fn.get("Environment", {}).get("Variables", {})
                    ai_vars = [k for k in env.keys() if any(p.match(k) for p in AI_ENV_VAR_PATTERNS)]
                    if ai_vars:
                        services.append({
                            "id": str(uuid4()),
                            "provider": self._infer_provider_from_vars(ai_vars),
                            "service_type": "aws_lambda",
                            "resource_name": fn["FunctionName"],
                            "endpoint": fn.get("FunctionArn"),
                            "env_vars_detected": ai_vars,
                            "risk_level": "high",
                            "discovered_by": "aws_lambda_scan",
                            "discovered_at": datetime.now(timezone.utc).isoformat(),
                            "metadata": {"runtime": fn.get("Runtime"), "arn": fn.get("FunctionArn")},
                        })

            logger.info(f"AWS scan: found {len(services)} AI service indicators")
        except ImportError:
            logger.warning("boto3 not installed; skipping AWS scan")
        except Exception as e:
            logger.error(f"AWS scan error: {e}")

        return services

    async def _scan_azure(self) -> List[dict]:
        """Scan Azure for OpenAI, Cognitive Services, and AI-related resources."""
        services = []
        try:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
            from azure.mgmt.resource import ResourceManagementClient

            credential = DefaultAzureCredential()
            cog_client = CognitiveServicesManagementClient(credential, settings.azure_subscription_id)
            res_client = ResourceManagementClient(credential, settings.azure_subscription_id)

            # Azure OpenAI and Cognitive Services
            accounts = cog_client.accounts.list()
            for account in accounts:
                services.append({
                    "id": str(uuid4()),
                    "provider": "azure_openai" if account.kind == "OpenAI" else "azure_cognitive_services",
                    "service_type": "azure_cognitive_account",
                    "resource_name": account.name,
                    "endpoint": account.properties.endpoint if account.properties else None,
                    "risk_level": "high",
                    "discovered_by": "azure_scan",
                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                    "metadata": {"kind": account.kind, "sku": account.sku.name if account.sku else None,
                                 "location": account.location},
                })

            # ML Workspaces
            ai_resources = res_client.resources.list(
                filter="resourceType eq 'Microsoft.MachineLearningServices/workspaces'"
            )
            for res in ai_resources:
                services.append({
                    "id": str(uuid4()),
                    "provider": "azure_ml",
                    "service_type": "azure_ml_workspace",
                    "resource_name": res.name,
                    "endpoint": None,
                    "risk_level": "medium",
                    "discovered_by": "azure_scan",
                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                    "metadata": {"location": res.location, "id": res.id},
                })

            logger.info(f"Azure scan: found {len(services)} AI service indicators")
        except ImportError:
            logger.warning("azure packages not installed; skipping Azure scan")
        except Exception as e:
            logger.error(f"Azure scan error: {e}")

        return services

    async def _scan_gcp(self) -> List[dict]:
        """Scan GCP for Vertex AI, AI Platform, and related resources."""
        services = []
        try:
            from google.cloud import aiplatform
            from google.oauth2 import service_account

            aiplatform.init(project=settings.gcp_project_id)
            endpoints = aiplatform.Endpoint.list()
            for ep in endpoints:
                services.append({
                    "id": str(uuid4()),
                    "provider": "google_vertex",
                    "service_type": "vertex_endpoint",
                    "resource_name": ep.display_name,
                    "endpoint": ep.resource_name,
                    "risk_level": "high",
                    "discovered_by": "gcp_scan",
                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                    "metadata": {"project": settings.gcp_project_id, "resource_name": ep.resource_name},
                })

            logger.info(f"GCP scan: found {len(services)} AI service indicators")
        except ImportError:
            logger.warning("google-cloud packages not installed; skipping GCP scan")
        except Exception as e:
            logger.error(f"GCP scan error: {e}")

        return services

    async def _scan_network(self) -> List[dict]:
        """Probe network CIDRs for AI services on known ports."""
        services = []
        ai_ports = [4000, 8000, 8080, 11434, 3000, 5000]

        for cidr in settings.network_scan_cidr_list:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                # Limit to /24 or smaller to avoid scanning huge ranges
                if network.num_addresses > 256:
                    logger.warning(f"Network {cidr} has > 256 hosts; truncating to first 256")
                    hosts = list(network.hosts())[:256]
                else:
                    hosts = list(network.hosts())

                tasks = []
                for host in hosts:
                    for port in ai_ports:
                        tasks.append(self._probe_http_endpoint(f"http://{host}:{port}"))

                results = await asyncio.gather(*tasks, return_exceptions=True)
                for result in results:
                    if isinstance(result, dict):
                        result["discovered_by"] = "network_probe"
                        services.append(result)

            except ValueError as e:
                logger.error(f"Invalid CIDR {cidr}: {e}")

        logger.info(f"Network scan: found {len(services)} AI services")
        return services

    async def _probe_http_endpoint(self, url: str, timeout: float = 3.0) -> Optional[dict]:
        """Probe an HTTP endpoint and check for AI service signatures."""
        try:
            async with aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=False),
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as session:
                # Probe common AI health/info endpoints
                for path in ["/health", "/v1/models", "/api/tags", "/api/version", "/", "/info"]:
                    try:
                        async with session.get(f"{url}{path}") as resp:
                            headers = dict(resp.headers)
                            body = await resp.text(errors="replace")

                            provider = self._detect_provider_from_response(headers, body, url)
                            if provider:
                                return {
                                    "id": str(uuid4()),
                                    "provider": provider,
                                    "service_type": "http_endpoint",
                                    "endpoint": url,
                                    "risk_level": AI_PROVIDER_SIGNATURES.get(provider, {}).get("risk_level", "medium"),
                                    "discovered_at": datetime.now(timezone.utc).isoformat(),
                                    "metadata": {"probe_path": path, "status_code": resp.status},
                                }
                    except (aiohttp.ClientError, asyncio.TimeoutError):
                        continue
        except Exception:
            pass
        return None

    def _detect_provider_from_response(self, headers: dict, body: str, url: str) -> Optional[str]:
        """Identify AI provider from HTTP response signatures."""
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}

        for provider, sigs in AI_PROVIDER_SIGNATURES.items():
            for domain in sigs.get("domains", []):
                if domain in url:
                    return provider
            for header in sigs.get("headers", []):
                if header in headers_lower:
                    return provider

        # Body-based detection
        body_lower = body.lower()
        if "ollama" in body_lower and "models" in body_lower:
            return "ollama"
        if '"object":"list"' in body_lower and '"data"' in body_lower:
            return "openai_compatible"
        if "litellm" in body_lower:
            return "litellm"
        if "vllm" in body_lower:
            return "vllm"

        return None

    def _extract_ai_env_vars(self, pod) -> List[str]:
        """Extract AI-related environment variable names from a K8s pod spec."""
        found = []
        for container in (pod.spec.containers or []):
            for env in (container.env or []):
                if env.name and any(p.match(env.name) for p in AI_ENV_VAR_PATTERNS):
                    found.append(env.name)
        return found

    def _extract_ai_secrets(self, secret) -> List[str]:
        """Extract AI-related keys from a K8s secret."""
        found = []
        for key in (secret.data or {}).keys():
            if any(p.match(key) for p in AI_ENV_VAR_PATTERNS):
                found.append(key)
        return found

    def _infer_provider_from_vars(self, var_names: List[str]) -> str:
        """Infer the AI provider from environment variable names."""
        names_upper = " ".join(var_names).upper()
        if "OPENAI" in names_upper:
            return "openai"
        if "ANTHROPIC" in names_upper:
            return "anthropic"
        if "COHERE" in names_upper:
            return "cohere"
        if "MISTRAL" in names_upper:
            return "mistral"
        if "HUGGINGFACE" in names_upper or "HF_TOKEN" in names_upper:
            return "huggingface"
        if "GOOGLE" in names_upper or "GEMINI" in names_upper or "VERTEX" in names_upper:
            return "google_vertex"
        if "BEDROCK" in names_upper:
            return "aws_bedrock"
        if "AZURE" in names_upper:
            return "azure_openai"
        if "GROQ" in names_upper:
            return "groq"
        if "TOGETHER" in names_upper:
            return "together_ai"
        return "unknown_ai_provider"

    async def _persist_services(self, services: List[dict]) -> None:
        """Upsert discovered services to the database."""
        from src.models import AIServiceDB
        for svc in services:
            try:
                obj = AIServiceDB(
                    id=svc["id"],
                    provider=svc.get("provider", "unknown"),
                    service_type=svc.get("service_type", "unknown"),
                    resource_name=svc.get("resource_name"),
                    namespace=svc.get("namespace"),
                    endpoint=svc.get("endpoint"),
                    risk_level=svc.get("risk_level", "medium"),
                    discovered_by=svc.get("discovered_by", "scan"),
                    env_vars_detected=json.dumps(svc.get("env_vars_detected", [])),
                    metadata=json.dumps(svc.get("metadata", {})),
                    discovered_at=datetime.now(timezone.utc),
                    last_seen_at=datetime.now(timezone.utc),
                    is_active=True,
                )
                self.db.add(obj)
            except Exception as e:
                logger.warning(f"Could not persist service {svc.get('id')}: {e}")
        try:
            await self.db.commit()
        except Exception as e:
            logger.error(f"DB commit failed: {e}")
            await self.db.rollback()
