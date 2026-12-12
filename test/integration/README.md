# kube-ssh integration suite

This suite is guarded by the `integration` build tag. It runs a locally built
`kube-ssh` binary against a real Kubernetes cluster and exercises SSH protocol
behavior through standard OpenSSH clients. It does not deploy the Helm chart;
the chart is covered by [the e2e suite](../e2e/README.md).

By default `make test-integration` creates a temporary kind cluster through
rootful podman, exports a temporary kubeconfig, runs the suite, and deletes the
cluster. It uses `sudo` for the kind lifecycle and never touches rootless
podman data.

```sh
make test-integration
```

To run against the cluster from the current kubeconfig instead:

```sh
KUBECONFIG=/path/to/kubeconfig make test-integration-existing
```

To test the node data plane, build and load the local image, then exercise both
node authentication modes:

```sh
make test-integration-node
```

This target creates a rootful kind cluster, builds `localhost/kube-ssh:integration`
from `bin/`, loads it into the cluster, installs the Helm chart with
`kubeSsh.managed.transport=cri`, and runs the `kubernetes` and `signed`
authentication cases through a locally started gateway.

Required commands:

- `kubectl`
- `ssh`
- `scp`
- `sftp`
- `ssh-keygen`
- `kind`
- rootful `podman` reachable through `sudo`

`make test-integration` builds the gateway for the host OS and a Linux
`kube-ssh-helper` for injection into test pods. Override the helper path or
architecture with:

```sh
KUBE_SSH_INTEGRATION_GATEWAY_PATH=/path/to/kube-ssh make test-integration
KUBE_SSH_INTEGRATION_HELPER_PATH=/path/to/kube-ssh-helper make test-integration
KUBE_SSH_INTEGRATION_HELPER_GOARCH=arm64 make test-integration
KUBE_SSH_INTEGRATION_KIND_IMAGE=kindest/node:v1.31.0 make test-integration
INTEGRATION_TIMEOUT=15m make test-integration
INTEGRATION_CLUSTER_NAME=kube-ssh-integration make test-integration
```

Filter tests with Kubernetes-style variables:

```sh
make test-integration FOCUS='TestSSH'
make test-integration SKIP='TestSFTP'
make test-integration TEST_ARGS='-count=1'
make test-integration FOCUS='TestDoesNotExist' E2E_COUNT=0
```

The suite covers:

- SSH exec command and exit code propagation
- legacy SCP upload and download through direct helper exec
- SFTP batch upload and download through direct helper exec
- container extension startup, `x11-req` environment injection, reverse `x11`
  channel open, and bidirectional data through `ssh_extension`

## Stress profile

The stress suite is guarded by both the `integration` and `stress` build tags.
It runs concurrent SSH clients, multiple active local forwards, and multiple
active remote forwards, then checks gateway RSS, gateway file descriptors,
test-process goroutines, test-process file descriptors, and test-process heap.

```bash
make test-stress
make test-stress STRESS_CLIENTS=200 STRESS_ITERATIONS=20 STRESS_ROUNDS=3
make test-stress STRESS_LOCAL_FORWARDS=20 STRESS_REMOTE_FORWARDS=10
make test-stress STRESS_FORWARD_CONNECTIONS=16 STRESS_FORWARD_BYTES=1048576
```

Defaults: 100 concurrent clients, 10 iterations, three rounds, 20 local
forwards, 16 remote forwards, 8 connections per forward, and 1 MiB per
connection. The final-round RSS growth is compared with the previous round so
one-time heap expansion does not hide a leak.
