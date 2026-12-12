# Development

## Prerequisites

- Go, using the version declared in `go.mod`
- Docker with Buildx for multi-architecture image releases
- Helm 3 for chart packaging, generated install manifests, and deployment e2e
- Access to a Kubernetes cluster through the current kubeconfig for integration tests
- kind and rootful podman when running integration or e2e tests in an ephemeral cluster

## Build

Build Linux amd64 and arm64 binaries into `bin/`:

```bash
make build
```

## Generate

Regenerate Kubernetes clients and CRDs:

```bash
make generate
```

Regenerate the standalone installation manifest:

```bash
make generate-install
```

## Test

The test layers and what each one owns are described in
[test/README.md](test/README.md).

Run unit tests:

```bash
make test
```

Run envtest for CRD schema and informer-backed runtime behavior:

```bash
make test-envtest
```

Run the integration suite (local gateway binary against kind):

```bash
make test-integration
```

Run the deployment e2e suite (Helm chart installed into kind):

```bash
make test-e2e
```

Run against an existing cluster instead of creating kind:

```bash
make test-integration-existing
make test-e2e-existing
```

Run the local high-load stress profile:

```bash
make test-stress
make test-stress STRESS_CLIENTS=200 STRESS_ITERATIONS=20 STRESS_ROUNDS=3
```

Run a focused integration test:

```bash
make test-integration FOCUS=TestAccessCRDAuthentication
```

## Benchmark

Run the SSH server, audit, Access policy, and authentication benchmarks:

```bash
make benchmark
```

Select benchmarks or change the sampling duration:

```bash
make benchmark BENCH=SSH BENCHTIME=5s BENCH_COUNT=5
```

Capture CPU and memory profiles for a concurrent SSH workload:

```bash
go test ./pkg/gateway -run '^$' \
  -bench BenchmarkSSHHandshakeExecParallel -benchtime=20s \
  -cpuprofile /tmp/kube-ssh-cpu.out \
  -memprofile /tmp/kube-ssh-mem.out

go tool pprof -http=:8080 /tmp/kube-ssh-cpu.out
```

The server benchmarks label server-side samples with `side=server`. Filter out
the in-process SSH client when reading a profile:

```bash
go tool pprof -tagfocus='side=server' /tmp/kube-ssh-cpu.out
```

Run the deployment e2e benchmark (kind + Helm release, including SFTP
throughput):

```bash
make benchmark-e2e
make benchmark-e2e E2E_BENCHTIME=5s
```

## Release

Build and push the multi-architecture image:

```bash
make release-image
```

Package and push the Helm chart:

```bash
make release-helm
```

Release both artifacts:

```bash
make release
```
