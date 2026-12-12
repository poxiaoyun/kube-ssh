# kube-ssh E2E

The E2E suite is guarded by the `e2e` build tag and exercises kube-ssh through real OpenSSH clients against a real Kubernetes cluster.

By default `make test-e2e` creates a temporary kind cluster through
rootful podman, exports a temporary kubeconfig, runs the suite, and deletes the
cluster. It uses `sudo` for the kind lifecycle and never touches rootless
podman data.

```sh
make test-e2e
```

To run against the cluster from the current kubeconfig instead:

```sh
KUBECONFIG=/path/to/kubeconfig make test-e2e-existing
```

To test the node data plane, build and load the local image, then exercise both
node authentication modes:

```sh
make test-e2e-node
```

This target creates a rootful kind cluster, builds `localhost/kube-ssh:e2e`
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

`make test-e2e` builds the gateway for the host OS and a Linux `kube-ssh-helper` for injection into test pods. Override the helper path or architecture with:

```sh
KUBE_SSH_E2E_GATEWAY_PATH=/path/to/kube-ssh make test-e2e
KUBE_SSH_E2E_HELPER_PATH=/path/to/kube-ssh-helper make test-e2e
E2E_HELPER_GOARCH=arm64 make test-e2e
KUBE_SSH_E2E_KIND_IMAGE=kindest/node:v1.31.0 make test-e2e
E2E_KIND_CREATE_TIMEOUT=10m E2E_TIMEOUT=15m make test-e2e
E2E_CLUSTER_NAME=kube-ssh-e2e make test-e2e
```

Filter tests with Kubernetes-style variables:

```sh
make test-e2e FOCUS='TestSSH'
make test-e2e SKIP='TestSFTP'
make test-e2e TEST_ARGS='-count=1'
make test-e2e FOCUS='TestDoesNotExist' E2E_COUNT=0
```

The initial suite covers:

- SSH exec command and exit code propagation
- legacy SCP upload and download through the built-in extension core
- SFTP batch upload and download through the built-in extension core
- container extension startup, `x11-req` environment injection, reverse `x11`
  channel open, and bidirectional data through `ssh_extension`
