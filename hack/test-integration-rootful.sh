#!/usr/bin/env bash
set -euo pipefail

KIND_BIN="${KIND_BIN:-$(command -v kind)}"
PROVIDER="${KIND_EXPERIMENTAL_PROVIDER:-podman}"
CLUSTER_NAME="${KUBE_SSH_INTEGRATION_CLUSTER_NAME:-kube-ssh-integration-$$}"
KUBECONFIG_FILE="$(sudo mktemp "/tmp/kube-ssh-integration-kubeconfig.XXXXXX")"
CREATE_TIMEOUT="${E2E_KIND_CREATE_TIMEOUT:-5m}"
TEST_TIMEOUT="${INTEGRATION_TIMEOUT:-${E2E_TIMEOUT:-10m}}"
TEST_COUNT="${E2E_COUNT:-1}"
TEST_TAGS="${INTEGRATION_TAGS:-integration}"

cleanup() {
  local status=$?
  sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
    "$KIND_BIN" delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  sudo rm -f "$KUBECONFIG_FILE"
  exit "$status"
}
trap cleanup EXIT INT TERM

image_args=()
if [[ -n "${KUBE_SSH_INTEGRATION_KIND_IMAGE:-}" ]]; then
  image_args=(--image "$KUBE_SSH_INTEGRATION_KIND_IMAGE")
fi

echo "creating rootful kind cluster $CLUSTER_NAME"
sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
  "$KIND_BIN" create cluster --name "$CLUSTER_NAME" --wait "$CREATE_TIMEOUT" "${image_args[@]}"

if [[ -n "${KUBE_SSH_INTEGRATION_NODE_IMAGE:-}" ]]; then
  echo "building node image $KUBE_SSH_INTEGRATION_NODE_IMAGE"
  sudo podman build --build-arg TARGETOS=linux --build-arg TARGETARCH=amd64 \
    -t "$KUBE_SSH_INTEGRATION_NODE_IMAGE" -f Dockerfile bin
  sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
    "$KIND_BIN" load docker-image "$KUBE_SSH_INTEGRATION_NODE_IMAGE" --name "$CLUSTER_NAME"
fi

sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
  "$KIND_BIN" export kubeconfig --name "$CLUSTER_NAME" --kubeconfig "$KUBECONFIG_FILE"
sudo chmod 644 "$KUBECONFIG_FILE"

KUBECONFIG="$KUBECONFIG_FILE" KUBE_SSH_INTEGRATION_USE_EXISTING_CLUSTER=true \
  go test -tags="$TEST_TAGS" ./test/integration -count="$TEST_COUNT" -v -timeout="$TEST_TIMEOUT" "$@"
