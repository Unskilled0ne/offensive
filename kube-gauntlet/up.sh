#!/usr/bin/env bash
# Create the kind cluster with API audit logging, install Kyverno and Tetragon at the
# pinned chart versions, and apply every policy.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=versions.env
source versions.env

mkdir -p .audit && chmod 777 .audit
kind get clusters 2>/dev/null | grep -qx gauntlet || kind create cluster --config cluster/kind.yaml --wait 180s

helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null
helm repo add cilium https://helm.cilium.io >/dev/null
helm repo update >/dev/null
helm upgrade --install kyverno kyverno/kyverno --version "$KYVERNO_CHART" -n kyverno --create-namespace \
  --set admissionController.replicas=1 --set backgroundController.replicas=1 \
  --set cleanupController.replicas=1 --set reportsController.replicas=1 --wait --timeout 10m
helm upgrade --install tetragon cilium/tetragon --version "$TETRAGON_CHART" -n kube-system --wait --timeout 10m

kubectl apply -f policies/namespaces.yaml
kubectl apply -f policies/kyverno/
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true validatingpolicy --all --timeout=120s
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true imagevalidatingpolicy --all --timeout=120s
kubectl apply -f policies/tetragon/
sleep 10  # Tetragon compiles and attaches the kprobes asynchronously
echo "cluster ready: run ./gauntlet.py"
