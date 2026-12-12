#!/usr/bin/env bash
set -euo pipefail

KIND_BIN="${KIND_BIN:-$(command -v kind)}"
PROVIDER="${KIND_EXPERIMENTAL_PROVIDER:-podman}"
CLUSTER_NAME="${KUBE_SSH_E2E_CLUSTER_NAME:-kube-ssh-e2e-$$}"
KUBECONFIG_FILE="$(sudo mktemp "/tmp/kube-ssh-e2e-kubeconfig.XXXXXX")"
CREATE_TIMEOUT="${E2E_KIND_CREATE_TIMEOUT:-5m}"
TEST_TIMEOUT="${E2E_TIMEOUT:-10m}"
TEST_COUNT="${E2E_COUNT:-1}"
IMAGE="${KUBE_SSH_E2E_IMAGE:-localhost/kube-ssh:e2e}"

cleanup() {
  local status=$?
  sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
    "$KIND_BIN" delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  sudo rm -f "$KUBECONFIG_FILE"
  exit "$status"
}
trap cleanup EXIT INT TERM

image_args=()
if [[ -n "${KUBE_SSH_E2E_KIND_IMAGE:-}" ]]; then
  image_args=(--image "$KUBE_SSH_E2E_KIND_IMAGE")
fi

echo "creating rootful kind cluster $CLUSTER_NAME"
sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
  "$KIND_BIN" create cluster --name "$CLUSTER_NAME" --wait "$CREATE_TIMEOUT" "${image_args[@]}"

echo "building gateway image $IMAGE"
sudo podman build --build-arg TARGETOS=linux --build-arg TARGETARCH=amd64 \
  -t "$IMAGE" -f Dockerfile bin
sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
  "$KIND_BIN" load docker-image "$IMAGE" --name "$CLUSTER_NAME"

sudo env PATH="$PATH" KIND_EXPERIMENTAL_PROVIDER="$PROVIDER" \
  "$KIND_BIN" export kubeconfig --name "$CLUSTER_NAME" --kubeconfig "$KUBECONFIG_FILE"
sudo chmod 644 "$KUBECONFIG_FILE"

test_args=(-tags=e2e ./test/e2e -count="$TEST_COUNT" -v -timeout="$TEST_TIMEOUT")
if [[ "${E2E_BENCH:-}" == "1" ]]; then
  test_args+=(-run '^$' -bench "${E2E_BENCH_PATTERN:-.}" -benchmem -benchtime="${E2E_BENCHTIME:-3s}")
fi

KUBECONFIG="$KUBECONFIG_FILE" KUBE_SSH_E2E_IMAGE="$IMAGE" \
  go test "${test_args[@]}" "$@"
