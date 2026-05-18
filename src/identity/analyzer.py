"""
Identity & Access Management Analyzer
Scans AI service permissions, API keys, and IAM policies.
Detects over-privileged identities and provides remediation guidance.
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from src.config import settings

logger = logging.getLogger(__name__)


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class PermissionFinding:
    finding_id: str = field(default_factory=lambda: str(uuid4()))
    service_id: str = ""
    resource_name: str = ""
    cloud_provider: str = ""
    identity_type: str = ""  # service_account | api_key | iam_role | user
    identity_name: str = ""
    permission: str = ""
    risk_level: RiskLevel = RiskLevel.LOW
    risk_reason: str = ""
    risk_score: float = 0.0
    remediation_steps: List[str] = field(default_factory=list)
    remediation_terraform: Optional[str] = None
    remediation_cli: Optional[str] = None
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)


# Permissions that are excessively broad for AI services
OVERPERMISSIVE_PATTERNS = {
    "aws": {
        "critical": [
            "iam:*", "*", "s3:*", "ec2:*", "lambda:*",
            "iam:CreateUser", "iam:AttachUserPolicy", "iam:PutUserPolicy",
            "iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy",
            "sts:AssumeRole",  # broad assume-role
            "secretsmanager:GetSecretValue",  # reading all secrets
        ],
        "high": [
            "s3:GetObject", "s3:ListBucket",  # unscoped
            "dynamodb:*", "rds:*",
            "bedrock:*",  # all Bedrock actions
            "sagemaker:CreateTrainingJob",
        ],
        "medium": [
            "cloudwatch:GetMetricData",
            "logs:DescribeLogGroups",
        ],
    },
    "azure": {
        "critical": [
            "Owner", "Contributor",
            "Microsoft.Authorization/*/Write",
            "Microsoft.Authorization/*/Delete",
        ],
        "high": [
            "Microsoft.CognitiveServices/*",
            "Microsoft.Storage/storageAccounts/*",
        ],
        "medium": [
            "Microsoft.MachineLearningServices/workspaces/read",
        ],
    },
    "gcp": {
        "critical": [
            "roles/owner", "roles/editor",
            "iam.serviceAccounts.actAs",
            "resourcemanager.projects.setIamPolicy",
        ],
        "high": [
            "roles/aiplatform.admin",
            "roles/storage.admin",
            "roles/secretmanager.secretAccessor",
        ],
        "medium": [
            "roles/aiplatform.user",
            "roles/bigquery.dataViewer",
        ],
    },
    "kubernetes": {
        "critical": [
            "cluster-admin",
            'verbs: ["*"]',
            'resources: ["*"]',
            "secrets: get/list",  # broad secret access
        ],
        "high": [
            "pods: exec",
            "serviceaccounts: create",
            "rolebindings: create",
        ],
        "medium": [
            "configmaps: get",
            "pods: list",
        ],
    },
}

# Recommended minimal permissions for AI services
LEAST_PRIVILEGE_TEMPLATES = {
    "aws_bedrock_readonly": {
        "description": "Minimal permissions to invoke Bedrock models",
        "permissions": [
            "bedrock:InvokeModel",
            "bedrock:InvokeModelWithResponseStream",
        ],
        "terraform": """
resource "aws_iam_policy" "bedrock_invoke_only" {
  name = "bedrock-invoke-only"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      Resource = "arn:aws:bedrock:*::foundation-model/*"
    }]
  })
}""",
        "cli": "aws iam create-policy --policy-name bedrock-invoke-only --policy-document file://bedrock-policy.json",
    },
    "k8s_ai_service": {
        "description": "Minimal K8s RBAC for AI service pods",
        "permissions": ["configmaps:get", "secrets:get (scoped)"],
        "terraform": """
resource "kubernetes_role" "ai_service_role" {
  metadata { name = "ai-service-role" }
  rule {
    api_groups     = [""]
    resources      = ["configmaps"]
    resource_names = ["ai-service-config"]
    verbs          = ["get"]
  }
}""",
        "cli": "kubectl create role ai-service-role --verb=get --resource=configmaps --resource-name=ai-service-config",
    },
}


class IAMAnalyzer:
    """Analyzes IAM policies, API keys, and service accounts for over-permissioning."""

    async def run_full_analysis(self) -> List[PermissionFinding]:
        """Run IAM analysis across all configured cloud providers."""
        findings = []

        tasks_map = {
            "aws": (settings.aws_enabled, self._analyze_aws),
            "azure": (settings.azure_enabled, self._analyze_azure),
            "gcp": (settings.gcp_enabled, self._analyze_gcp),
            "kubernetes": (settings.k8s_enabled, self._analyze_kubernetes),
        }

        for provider, (enabled, fn) in tasks_map.items():
            if enabled:
                try:
                    provider_findings = await fn()
                    findings.extend(provider_findings)
                    logger.info(f"IAM analysis [{provider}]: {len(provider_findings)} findings")
                except Exception as e:
                    logger.error(f"IAM analysis failed for {provider}: {e}")

        return findings

    async def _analyze_aws(self) -> List[PermissionFinding]:
        findings = []
        try:
            import boto3
            session = boto3.Session(region_name=settings.aws_region)
            iam = session.client("iam")

            # Analyze all IAM roles
            paginator = iam.get_paginator("list_roles")
            for page in paginator.paginate():
                for role in page["Roles"]:
                    role_name = role["RoleName"]
                    try:
                        # Get inline policies
                        inline_policies = iam.list_role_policies(RoleName=role_name)
                        for policy_name in inline_policies["PolicyNames"]:
                            policy_doc = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                            findings.extend(self._check_aws_policy(
                                policy_doc["PolicyDocument"],
                                role_name,
                                "iam_role",
                                policy_name,
                            ))

                        # Get attached managed policies
                        attached = iam.list_attached_role_policies(RoleName=role_name)
                        for policy in attached["AttachedPolicies"]:
                            if policy["PolicyArn"].startswith("arn:aws:iam::aws:policy/AdministratorAccess"):
                                findings.append(PermissionFinding(
                                    resource_name=role_name,
                                    cloud_provider="aws",
                                    identity_type="iam_role",
                                    identity_name=role_name,
                                    permission="AdministratorAccess",
                                    risk_level=RiskLevel.CRITICAL,
                                    risk_reason="AdministratorAccess policy grants full AWS access",
                                    risk_score=1.0,
                                    remediation_steps=[
                                        "1. Identify the minimum required permissions for this role",
                                        "2. Create a custom policy with only those permissions",
                                        "3. Detach AdministratorAccess: aws iam detach-role-policy",
                                        "4. Attach the least-privilege custom policy",
                                    ],
                                    remediation_cli=f"aws iam detach-role-policy --role-name {role_name} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
                                ))
                    except Exception as e:
                        logger.debug(f"Cannot analyze role {role_name}: {e}")

            # Check API keys age and usage
            users = iam.list_users()
            for user in users["Users"]:
                keys = iam.list_access_keys(UserName=user["UserName"])
                for key in keys["AccessKeyMetadata"]:
                    key_age_days = (
                        datetime.now(timezone.utc) - key["CreateDate"].replace(tzinfo=timezone.utc)
                    ).days
                    if key_age_days > 90:
                        findings.append(PermissionFinding(
                            resource_name=user["UserName"],
                            cloud_provider="aws",
                            identity_type="api_key",
                            identity_name=key["AccessKeyId"][:8] + "...",
                            permission="API key rotation overdue",
                            risk_level=RiskLevel.HIGH if key_age_days > 180 else RiskLevel.MEDIUM,
                            risk_reason=f"API key is {key_age_days} days old (>90 days is a violation)",
                            risk_score=min(1.0, key_age_days / 365.0),
                            remediation_steps=[
                                f"1. Create a new access key: aws iam create-access-key --user-name {user['UserName']}",
                                "2. Update all applications using the old key",
                                f"3. Deactivate old key: aws iam update-access-key --status Inactive",
                                f"4. Delete old key: aws iam delete-access-key",
                            ],
                            remediation_cli=f"aws iam create-access-key --user-name {user['UserName']}",
                        ))

        except ImportError:
            logger.warning("boto3 not installed; skipping AWS IAM analysis")
        except Exception as e:
            logger.error(f"AWS IAM analysis error: {e}")

        return findings

    def _check_aws_policy(self, policy_doc: dict, resource_name: str,
                          identity_type: str, policy_name: str) -> List[PermissionFinding]:
        findings = []
        for statement in policy_doc.get("Statement", []):
            if statement.get("Effect") != "Allow":
                continue

            actions = statement.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            resources = statement.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]

            for action in actions:
                for severity, patterns in OVERPERMISSIVE_PATTERNS["aws"].items():
                    if action in patterns or action == "*":
                        risk_map = {"critical": RiskLevel.CRITICAL, "high": RiskLevel.HIGH, "medium": RiskLevel.MEDIUM}
                        score_map = {"critical": 0.9, "high": 0.65, "medium": 0.35}
                        has_wildcard_resource = "*" in resources

                        findings.append(PermissionFinding(
                            resource_name=resource_name,
                            cloud_provider="aws",
                            identity_type=identity_type,
                            identity_name=resource_name,
                            permission=f"{action} (policy: {policy_name})",
                            risk_level=risk_map[severity],
                            risk_reason=f"Overpermissive action '{action}'" +
                                       (" on all resources (*)" if has_wildcard_resource else ""),
                            risk_score=score_map[severity] * (1.2 if has_wildcard_resource else 1.0),
                            remediation_steps=[
                                f"1. Remove permission '{action}' from policy '{policy_name}'",
                                "2. Replace with the most specific action needed",
                                "3. Scope the resource ARN to the minimum required",
                                "4. Use IAM Access Analyzer to validate the policy",
                            ],
                        ))
        return findings

    async def _analyze_azure(self) -> List[PermissionFinding]:
        findings = []
        try:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.authorization import AuthorizationManagementClient

            credential = DefaultAzureCredential()
            auth_client = AuthorizationManagementClient(credential, settings.azure_subscription_id)

            role_assignments = auth_client.role_assignments.list_for_subscription()
            for assignment in role_assignments:
                role_def = auth_client.role_definitions.get_by_id(assignment.role_definition_id)
                role_name = role_def.role_name if role_def else "Unknown"

                for severity, patterns in OVERPERMISSIVE_PATTERNS["azure"].items():
                    if role_name in patterns or any(
                        perm in [p.actions for p in (role_def.permissions or [])]
                        for perm in patterns
                    ):
                        risk_map = {"critical": RiskLevel.CRITICAL, "high": RiskLevel.HIGH, "medium": RiskLevel.MEDIUM}
                        findings.append(PermissionFinding(
                            resource_name=assignment.scope or "subscription",
                            cloud_provider="azure",
                            identity_type="azure_role_assignment",
                            identity_name=assignment.principal_id or "unknown",
                            permission=role_name,
                            risk_level=risk_map[severity],
                            risk_reason=f"Azure role '{role_name}' is overly broad for AI services",
                            risk_score={"critical": 0.9, "high": 0.65, "medium": 0.35}[severity],
                            remediation_steps=[
                                f"1. Remove the '{role_name}' role assignment",
                                "2. Create a custom role with minimum permissions",
                                "3. Assign at resource-group level, not subscription level",
                                "4. Enable Azure AD PIM for just-in-time access",
                            ],
                            remediation_cli=f"az role assignment delete --assignee {assignment.principal_id} --role '{role_name}' --scope {assignment.scope}",
                        ))
        except ImportError:
            logger.warning("azure packages not installed; skipping Azure IAM analysis")
        except Exception as e:
            logger.error(f"Azure IAM analysis error: {e}")

        return findings

    async def _analyze_gcp(self) -> List[PermissionFinding]:
        findings = []
        try:
            from googleapiclient.discovery import build
            from google.oauth2 import service_account

            crm = build("cloudresourcemanager", "v1")
            policy = crm.projects().getIamPolicy(resource=settings.gcp_project_id, body={}).execute()

            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                members = binding.get("members", [])

                for severity, patterns in OVERPERMISSIVE_PATTERNS["gcp"].items():
                    if role in patterns:
                        risk_map = {"critical": RiskLevel.CRITICAL, "high": RiskLevel.HIGH, "medium": RiskLevel.MEDIUM}
                        for member in members:
                            findings.append(PermissionFinding(
                                resource_name=settings.gcp_project_id,
                                cloud_provider="gcp",
                                identity_type="gcp_iam_binding",
                                identity_name=member,
                                permission=role,
                                risk_level=risk_map[severity],
                                risk_reason=f"GCP role '{role}' is overly broad for AI services",
                                risk_score={"critical": 0.9, "high": 0.65, "medium": 0.35}[severity],
                                remediation_steps=[
                                    f"1. Remove binding: gcloud projects remove-iam-policy-binding {settings.gcp_project_id} --member={member} --role={role}",
                                    "2. Create a custom role with minimum permissions",
                                    "3. Use workload identity federation instead of service account keys",
                                ],
                                remediation_cli=f"gcloud projects remove-iam-policy-binding {settings.gcp_project_id} --member='{member}' --role='{role}'",
                            ))
        except ImportError:
            logger.warning("google-api-python-client not installed; skipping GCP IAM analysis")
        except Exception as e:
            logger.error(f"GCP IAM analysis error: {e}")

        return findings

    async def _analyze_kubernetes(self) -> List[PermissionFinding]:
        findings = []
        try:
            from kubernetes import client as k8s_client, config as k8s_config

            try:
                k8s_config.load_incluster_config()
            except k8s_config.ConfigException:
                k8s_config.load_kube_config()

            rbac = k8s_client.RbacAuthorizationV1Api()

            # Check ClusterRoleBindings
            bindings = rbac.list_cluster_role_binding()
            for binding in bindings.items:
                role_ref = binding.role_ref
                if role_ref.name == "cluster-admin":
                    for subject in (binding.subjects or []):
                        findings.append(PermissionFinding(
                            resource_name="cluster",
                            cloud_provider="kubernetes",
                            identity_type="service_account" if subject.kind == "ServiceAccount" else "user",
                            identity_name=f"{subject.namespace}/{subject.name}" if subject.namespace else subject.name,
                            permission="cluster-admin",
                            risk_level=RiskLevel.CRITICAL,
                            risk_reason="cluster-admin grants full cluster access; never appropriate for AI services",
                            risk_score=1.0,
                            remediation_steps=[
                                f"1. Remove cluster-admin binding: kubectl delete clusterrolebinding {binding.metadata.name}",
                                "2. Create a namespace-scoped Role with minimal permissions",
                                "3. Bind the Role to the specific service account",
                            ],
                            remediation_cli=f"kubectl delete clusterrolebinding {binding.metadata.name}",
                            remediation_terraform=LEAST_PRIVILEGE_TEMPLATES["k8s_ai_service"]["terraform"],
                        ))

            # Check for service accounts with auto-mounted tokens
            v1 = k8s_client.CoreV1Api()
            namespaces = settings.k8s_namespace_list or [
                ns.metadata.name for ns in v1.list_namespace().items
            ]
            for ns in namespaces:
                sas = v1.list_namespaced_service_account(namespace=ns)
                for sa in sas.items:
                    if sa.automount_service_account_token is None or sa.automount_service_account_token:
                        if sa.metadata.name != "default":  # default SA token mounting is expected
                            findings.append(PermissionFinding(
                                resource_name=f"{ns}/{sa.metadata.name}",
                                cloud_provider="kubernetes",
                                identity_type="service_account",
                                identity_name=sa.metadata.name,
                                permission="automountServiceAccountToken: true",
                                risk_level=RiskLevel.MEDIUM,
                                risk_reason="Auto-mounting service account tokens exposes K8s API credentials to AI workloads",
                                risk_score=0.4,
                                remediation_steps=[
                                    f"1. Set automountServiceAccountToken: false in the ServiceAccount spec",
                                    "2. Only mount tokens explicitly where needed via pod spec",
                                    "3. Use projected volumes with expiry for token mounting",
                                ],
                                remediation_cli=f"kubectl patch serviceaccount {sa.metadata.name} -n {ns} -p '{{\"automountServiceAccountToken\": false}}'",
                            ))

        except ImportError:
            logger.warning("kubernetes package not installed; skipping K8s IAM analysis")
        except Exception as e:
            logger.error(f"K8s IAM analysis error: {e}")

        return findings
