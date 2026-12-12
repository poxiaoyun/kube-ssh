# kube-ssh e2e suite

This suite is guarded by the `e2e` build tag. It deploys the Helm chart into a
real cluster and verifies the released gateway through its Service, rather than
running a local binary.

```sh
make test-e2e
```

`make test-e2e` builds the gateway image, creates a temporary rootful kind
cluster, loads the image, installs the chart, runs the suite, and deletes the
cluster. It requires:

- `kubectl`
- `helm`
- `ssh`
- `ssh-keygen`
- `kind`
- rootful `podman` reachable through `sudo`

To run against an existing cluster with a preloaded image:

```sh
KUBECONFIG=/path/to/kubeconfig \
KUBE_SSH_E2E_IMAGE=localhost/kube-ssh:e2e \
make test-e2e-existing
```

The suite installs the chart into a temporary namespace, creates a Pod and an
Access, port-forwards the chart Service, and runs an SSH exec through the
deployed gateway. It verifies the chart CRDs, RBAC, image wiring, Service, host
key mount, and Access target path.

Override the image, timeout, or cluster name with:

```sh
E2E_IMAGE=registry.example.com/kube-ssh:test make test-e2e
E2E_TIMEOUT=15m make test-e2e
E2E_CLUSTER_NAME=kube-ssh-e2e make test-e2e
```

Run the deployment benchmark (chart install once, then handshake, exec, and
SFTP throughput sub-benchmarks against the Service):

```bash
make benchmark-e2e
make benchmark-e2e E2E_BENCHTIME=5s
```
