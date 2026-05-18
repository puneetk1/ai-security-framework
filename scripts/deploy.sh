#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# AI Security Framework — Deployment Script
# Supports: docker-compose (local/dev), Kubernetes (raw manifests), Helm
# Usage:
#   ./scripts/deploy.sh docker     — deploy with docker-compose
#   ./scripts/deploy.sh k8s        — deploy raw K8s manifests
#   ./scripts/deploy.sh helm       — deploy via Helm chart
#   ./scripts/deploy.sh teardown   — remove all resources
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
ok()   { echo -e "${GREEN}[OK]${NC}    $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC}  $*"; }
err()  { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
NAMESPACE="ai-security"

# ─── Check prerequisites ──────────────────────────────────────────────────────
check_prereqs() {
    local mode="$1"
    log "Checking prerequisites for mode: $mode"
    command -v docker &>/dev/null || err "docker is required"

    if [[ "$mode" == "k8s" ]] || [[ "$mode" == "helm" ]]; then
        command -v kubectl &>/dev/null || err "kubectl is required"
        kubectl cluster-info &>/dev/null || err "No active Kubernetes cluster"
    fi
    if [[ "$mode" == "helm" ]]; then
        command -v helm &>/dev/null || err "helm is required"
    fi
    ok "Prerequisites satisfied"
}

# ─── Validate .env file ───────────────────────────────────────────────────────
validate_env() {
    if [[ ! -f "$ROOT_DIR/.env" ]]; then
        warn ".env file not found — copying .env.example"
        if [[ -f "$ROOT_DIR/.env.example" ]]; then
            cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
            warn "Edit $ROOT_DIR/.env with your actual values before deploying to production"
        else
            err ".env.example not found either. Create .env manually."
        fi
    fi

    # Check for required vars
    local required_vars=("POSTGRES_PASSWORD" "REDIS_PASSWORD" "LITELLM_MASTER_KEY" "SECRET_KEY")
    local missing=()
    for var in "${required_vars[@]}"; do
        if ! grep -q "^${var}=.\+" "$ROOT_DIR/.env" 2>/dev/null; then
            missing+=("$var")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "Missing required env vars in .env: ${missing[*]}"
        warn "Continuing anyway — ensure these are set before production use"
    fi
}

# ─── Docker Compose deploy ────────────────────────────────────────────────────
deploy_docker() {
    log "Building AI Security Framework Docker image..."
    docker build -t ai-security-framework:latest "$ROOT_DIR" --target runtime

    log "Starting all services with docker-compose..."
    cd "$ROOT_DIR"
    docker compose up -d --wait

    ok "Services started!"
    echo ""
    echo "  API:        http://localhost:8080"
    echo "  API Docs:   http://localhost:8080/docs"
    echo "  LiteLLM:    http://localhost:4000"
    echo "  Grafana:    http://localhost:3001  (admin / from .env)"
    echo "  Prometheus: http://localhost:9091"
    echo ""
    log "To include Elasticsearch/Kibana: docker compose --profile siem up -d"
}

# ─── Kubernetes raw manifests ─────────────────────────────────────────────────
deploy_k8s() {
    log "Deploying to Kubernetes namespace: $NAMESPACE"

    # Build and push image
    local registry="${REGISTRY:-}"
    if [[ -n "$registry" ]]; then
        log "Pushing image to $registry..."
        docker build -t "${registry}/ai-security-framework:latest" "$ROOT_DIR"
        docker push "${registry}/ai-security-framework:latest"
    else
        warn "REGISTRY not set — using local image. Ensure nodes can pull ai-security-framework:latest"
        docker build -t ai-security-framework:latest "$ROOT_DIR"
    fi

    log "Applying Kubernetes manifests..."
    kubectl apply -f "$ROOT_DIR/kubernetes/namespace.yaml"
    kubectl apply -f "$ROOT_DIR/kubernetes/rbac.yaml"
    kubectl apply -f "$ROOT_DIR/kubernetes/configmap.yaml"
    kubectl apply -f "$ROOT_DIR/kubernetes/deployment.yaml"
    kubectl apply -f "$ROOT_DIR/kubernetes/service.yaml"

    log "Waiting for deployments to be ready..."
    kubectl rollout status deployment/ai-security-api -n "$NAMESPACE" --timeout=300s
    kubectl rollout status deployment/litellm-proxy -n "$NAMESPACE" --timeout=300s

    ok "Kubernetes deployment complete!"
    echo ""
    kubectl get pods -n "$NAMESPACE"
    echo ""
    log "Access via: kubectl port-forward svc/ai-security-api 8080:8080 -n $NAMESPACE"
}

# ─── Helm deploy ──────────────────────────────────────────────────────────────
deploy_helm() {
    log "Deploying via Helm..."

    local values_file="${VALUES_FILE:-$ROOT_DIR/helm/ai-security/values.yaml}"
    local release_name="${RELEASE_NAME:-ai-security}"

    # Update helm dependencies
    helm dependency update "$ROOT_DIR/helm/ai-security"

    # Deploy
    helm upgrade --install "$release_name" "$ROOT_DIR/helm/ai-security" \
        --namespace "$NAMESPACE" \
        --create-namespace \
        --values "$values_file" \
        --wait \
        --timeout 10m \
        --atomic

    ok "Helm deployment complete!"
    helm status "$release_name" -n "$NAMESPACE"
}

# ─── Teardown ────────────────────────────────────────────────────────────────
teardown() {
    local mode="${1:-docker}"
    warn "Tearing down AI Security Framework (mode: $mode)"

    if [[ "$mode" == "docker" ]]; then
        cd "$ROOT_DIR"
        docker compose down -v
        ok "Docker Compose stack removed"
    elif [[ "$mode" == "k8s" ]]; then
        kubectl delete namespace "$NAMESPACE" --ignore-not-found
        ok "Kubernetes namespace $NAMESPACE deleted"
    elif [[ "$mode" == "helm" ]]; then
        helm uninstall "${RELEASE_NAME:-ai-security}" -n "$NAMESPACE"
        kubectl delete namespace "$NAMESPACE" --ignore-not-found
        ok "Helm release and namespace removed"
    fi
}

# ─── Main ────────────────────────────────────────────────────────────────────
main() {
    local cmd="${1:-help}"

    echo "═══════════════════════════════════════════════════════"
    echo "  AI Security Framework — Deployment Script v1.0.0"
    echo "═══════════════════════════════════════════════════════"

    case "$cmd" in
        docker)
            check_prereqs docker
            validate_env
            deploy_docker
            ;;
        k8s)
            check_prereqs k8s
            validate_env
            deploy_k8s
            ;;
        helm)
            check_prereqs helm
            validate_env
            deploy_helm
            ;;
        teardown)
            teardown "${2:-docker}"
            ;;
        help|*)
            echo ""
            echo "Usage: $0 <command>"
            echo ""
            echo "Commands:"
            echo "  docker      Deploy with docker-compose (local/dev)"
            echo "  k8s         Deploy raw Kubernetes manifests"
            echo "  helm        Deploy via Helm chart"
            echo "  teardown    Remove all resources"
            echo ""
            echo "Environment:"
            echo "  REGISTRY    Docker registry for K8s image push (e.g. registry.example.com/aisec)"
            echo "  VALUES_FILE Path to custom Helm values file"
            echo "  RELEASE_NAME Helm release name (default: ai-security)"
            echo ""
            ;;
    esac
}

main "$@"
