# Test layers

| Layer | Location | Runtime | Command | Owns |
| --- | --- | --- | --- | --- |
| Unit | `pkg/...` | none | `make test` | Pure logic, parsing, policy composition, protocol state machines without a cluster |
| Envtest | `pkg/gateway` (`//go:build envtest`) | kube-apiserver and etcd only | `make test-envtest` | CRD schema, Access informer cache, status controller, credential matching, and Access runtime assembly |
| Integration | `test/integration` (`//go:build integration`) | kind cluster plus a locally started gateway and helper | `make test-integration` | SSH sessions, Access targeting, helper commands, forwarding, and extension behavior through real OpenSSH clients |
| Deployment e2e | `test/e2e` (`//go:build e2e`) | kind cluster plus the Helm release | `make test-e2e` | Chart CRDs, RBAC, Deployment rollout, Service, host-key Secret, image wiring, and SSH through the deployed gateway |

Envtest sits below integration: it provides a real Kubernetes API server and
etcd, but no kubelet, scheduler, CNI, gateway process, or SSH client. Its suite
stays next to `pkg/gateway` because it exercises unexported Access runtime
assembly; a `test/envtest` package would either duplicate that setup or force
test-only production seams.

`make test-envtest` installs `setup-envtest` and sets `KUBEBUILDER_ASSETS`; the
suite does not download control-plane binaries implicitly.

`make test-e2e-compile` compiles the integration and deployment suites without
running them. CI runs it on every build and runs the suites in a separate kind
job.
