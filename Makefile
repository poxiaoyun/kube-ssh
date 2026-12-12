BUILD_DATE ?= $(shell date -u +'%Y-%m-%dT%H:%M:%SZ')
GIT_VERSION ?= $(shell git describe --tags --dirty --always 2>/dev/null || echo dev)
GIT_COMMIT ?= $(shell git rev-parse --verify HEAD 2>/dev/null || echo unknown)
VERSION ?= $(shell echo "$(GIT_VERSION)" | sed -e 's/^v//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+' || echo 0.0.0)

BIN_DIR ?= bin
IMAGE_REGISTRY ?= registry.cn-hangzhou.aliyuncs.com
IMAGE_REPOSITORY ?= xiaoshiai
IMAGE_NAME ?= kube-ssh
CHART_DIR ?= deploy/kube-ssh
HELM_OCI_REGISTRY ?= registry.xiaoshiai.cn
REGISTRY_USERNAME ?=
REGISTRY_PASSWORD ?=
INTEGRATION_HELPER_GOOS ?= linux
INTEGRATION_HELPER_GOARCH ?= $(if $(KUBE_SSH_INTEGRATION_HELPER_GOARCH),$(KUBE_SSH_INTEGRATION_HELPER_GOARCH),$(shell go env GOARCH))
INTEGRATION_HELPER ?= $(BIN_DIR)/integration/kube-ssh-helper-$(INTEGRATION_HELPER_GOOS)-$(INTEGRATION_HELPER_GOARCH)

LDFLAGS += -w -s
LDFLAGS += -X 'xiaoshiai.cn/kube-ssh/pkg/version.gitVersion=$(GIT_VERSION)'
LDFLAGS += -X 'xiaoshiai.cn/kube-ssh/pkg/version.gitCommit=$(GIT_COMMIT)'
LDFLAGS += -X 'xiaoshiai.cn/kube-ssh/pkg/version.buildDate=$(BUILD_DATE)'

.PHONY: all
all: build

.PHONY: generate
generate: generate-code generate-crd

.PHONY: generate-code
generate-code:
	@echo "Generating Kubernetes client code..."
	@./hack/update-codegen.sh

.PHONY: generate-crd
generate-crd: controller-gen
	@echo "Generating CRD manifests..."
	$(CONTROLLER_GEN) paths="./apis/..." crd output:crd:artifacts:config=$(CHART_DIR)/crds

.PHONY: build
build: build-binary

define build-binary
	@echo "Building ${1}-${2}";
	@mkdir -p ${BIN_DIR}/${1}-${2};
	GOOS=${1} GOARCH=${2} CGO_ENABLED=0 go build -ldflags="${LDFLAGS}" -o ${BIN_DIR}/${1}-${2} ./cmd/...
endef

.PHONY: build-binary
build-binary:
	$(call build-binary,linux,amd64)
	$(call build-binary,linux,arm64)

BUILDX_PLATFORMS ?= linux/amd64,linux/arm64
.PHONY: release-image
release-image: build-binary
	docker buildx build --platform=$(BUILDX_PLATFORMS) --provenance=false --push -t $(IMAGE_REGISTRY)/$(IMAGE_REPOSITORY)/$(IMAGE_NAME):$(GIT_VERSION) -f Dockerfile $(BIN_DIR)

.PHONY: build-helm
build-helm:
	helm dependency build $(CHART_DIR)
	helm package $(CHART_DIR) --version=$(VERSION) --app-version=$(GIT_VERSION) --destination $(BIN_DIR)

.PHONY: release-helm
release-helm: build-helm
	helm push $(BIN_DIR)/kube-ssh-$(VERSION).tgz oci://$(HELM_OCI_REGISTRY)/charts

.PHONY: generate-install
generate-install:
	helm template kube-ssh $(CHART_DIR) --version=$(VERSION) --namespace kube-ssh --include-crds --set kubeSsh.hostKey.autoGenerate=false > deploy/install.yaml

.PHONY: release
release: release-image release-helm

.PHONY: login
login:
	docker login $(IMAGE_REGISTRY) -u $(REGISTRY_USERNAME) -p $(REGISTRY_PASSWORD)
	helm registry login $(HELM_OCI_REGISTRY) -u $(REGISTRY_USERNAME) -p $(REGISTRY_PASSWORD)

.PHONY: test
test:
	go test ./...
	cd extension-protocol && go test ./...

BENCH ?= .
BENCHTIME ?= 3s
BENCH_COUNT ?= 3
BENCH_ARGS ?=
.PHONY: benchmark
benchmark:
	go test ./pkg/gateway ./pkg/audit ./pkg/accesspolicy ./pkg/authn -run '^$$' -bench '$(BENCH)' -benchmem -benchtime=$(BENCHTIME) -count=$(BENCH_COUNT) $(BENCH_ARGS)

ENVTEST_K8S_VERSION ?= 1.37.0
ENVTEST_BIN ?= $(BIN_DIR)/setup-envtest

.PHONY: envtest
envtest:
	@mkdir -p $(BIN_DIR)
	GOBIN=$(abspath $(BIN_DIR)) go install sigs.k8s.io/controller-runtime/tools/setup-envtest@v0.24.1

.PHONY: test-envtest
test-envtest: envtest
	KUBEBUILDER_ASSETS="$$($(ENVTEST_BIN) use $(ENVTEST_K8S_VERSION) -p path)" go test -tags=envtest ./pkg/gateway -run Envtest -count=1 -v

.PHONY: integration-build
integration-build: build
	@mkdir -p $(dir $(INTEGRATION_HELPER))
	CGO_ENABLED=0 GOOS=$(INTEGRATION_HELPER_GOOS) GOARCH=$(INTEGRATION_HELPER_GOARCH) go build -ldflags="$(LDFLAGS)" -o $(INTEGRATION_HELPER) ./cmd/kube-ssh-helper

INTEGRATION_TIMEOUT ?= 10m
E2E_TIMEOUT ?= 10m
E2E_KIND_CREATE_TIMEOUT ?= 5m
INTEGRATION_CLUSTER_NAME ?=
E2E_CLUSTER_NAME ?=
INTEGRATION_NODE_IMAGE ?= localhost/kube-ssh:integration
E2E_IMAGE ?= localhost/kube-ssh:e2e
E2E_BENCHTIME ?= 3s
E2E_BENCH_PATTERN ?= .
E2E_BENCH_ARGS ?=
E2E_COUNT ?= 1
E2E_TEST_ARGS ?=
ifneq ($(FOCUS),)
E2E_TEST_ARGS += -run '$(FOCUS)'
endif
ifneq ($(SKIP),)
E2E_TEST_ARGS += -skip '$(SKIP)'
endif

.PHONY: test-integration
test-integration: integration-build
	INTEGRATION_TIMEOUT=$(INTEGRATION_TIMEOUT) \
	E2E_KIND_CREATE_TIMEOUT=$(E2E_KIND_CREATE_TIMEOUT) \
	KUBE_SSH_INTEGRATION_CLUSTER_NAME=$(INTEGRATION_CLUSTER_NAME) \
	E2E_COUNT=$(E2E_COUNT) \
	./hack/test-integration-rootful.sh $(E2E_TEST_ARGS) $(TEST_ARGS)

.PHONY: test-integration-existing
test-integration-existing: integration-build
	KUBE_SSH_INTEGRATION_KIND_CREATE_TIMEOUT=$(E2E_KIND_CREATE_TIMEOUT) go test -tags=integration ./test/integration -count=$(E2E_COUNT) -v -timeout=$(INTEGRATION_TIMEOUT) $(E2E_TEST_ARGS) $(TEST_ARGS)

.PHONY: test-integration-node
test-integration-node: integration-build
	KUBE_SSH_INTEGRATION_NODE_IMAGE=$(INTEGRATION_NODE_IMAGE) \
	INTEGRATION_TIMEOUT=$(INTEGRATION_TIMEOUT) \
	E2E_KIND_CREATE_TIMEOUT=$(E2E_KIND_CREATE_TIMEOUT) \
	./hack/test-integration-rootful.sh -run 'TestNodeDataPlane'

STRESS_CLIENTS ?= 100
STRESS_ITERATIONS ?= 10
STRESS_ROUNDS ?= 3
STRESS_LOCAL_FORWARDS ?= 20
STRESS_REMOTE_FORWARDS ?= 16
STRESS_FORWARD_CONNECTIONS ?= 8
STRESS_FORWARD_BYTES ?= 1048576

.PHONY: test-stress
test-stress: integration-build
	INTEGRATION_TAGS='integration stress' \
	INTEGRATION_TIMEOUT=$(INTEGRATION_TIMEOUT) \
	E2E_KIND_CREATE_TIMEOUT=$(E2E_KIND_CREATE_TIMEOUT) \
	KUBE_SSH_INTEGRATION_CLUSTER_NAME=$(INTEGRATION_CLUSTER_NAME) \
	E2E_COUNT=1 \
	STRESS_CLIENTS=$(STRESS_CLIENTS) \
	STRESS_ITERATIONS=$(STRESS_ITERATIONS) \
	STRESS_ROUNDS=$(STRESS_ROUNDS) \
	STRESS_LOCAL_FORWARDS=$(STRESS_LOCAL_FORWARDS) \
	STRESS_REMOTE_FORWARDS=$(STRESS_REMOTE_FORWARDS) \
	STRESS_FORWARD_CONNECTIONS=$(STRESS_FORWARD_CONNECTIONS) \
	STRESS_FORWARD_BYTES=$(STRESS_FORWARD_BYTES) \
	./hack/test-integration-rootful.sh -run '^TestStress'

.PHONY: test-e2e
test-e2e: build-binary
	E2E_TIMEOUT=$(E2E_TIMEOUT) \
	E2E_KIND_CREATE_TIMEOUT=$(E2E_KIND_CREATE_TIMEOUT) \
	E2E_CLUSTER_NAME=$(E2E_CLUSTER_NAME) \
	E2E_COUNT=$(E2E_COUNT) \
	KUBE_SSH_E2E_IMAGE=$(E2E_IMAGE) \
	./hack/test-e2e-rootful.sh $(E2E_TEST_ARGS) $(TEST_ARGS)

.PHONY: test-e2e-existing
test-e2e-existing:
	KUBE_SSH_E2E_IMAGE=$(E2E_IMAGE) go test -tags=e2e ./test/e2e -count=$(E2E_COUNT) -v -timeout=$(E2E_TIMEOUT) $(E2E_TEST_ARGS) $(TEST_ARGS)

.PHONY: benchmark-e2e
benchmark-e2e: build-binary
	E2E_TIMEOUT=$(E2E_TIMEOUT) \
	E2E_KIND_CREATE_TIMEOUT=$(E2E_KIND_CREATE_TIMEOUT) \
	E2E_CLUSTER_NAME=$(E2E_CLUSTER_NAME) \
	E2E_COUNT=$(E2E_COUNT) \
	E2E_BENCH=1 \
	E2E_BENCHTIME=$(E2E_BENCHTIME) \
	E2E_BENCH_PATTERN='$(E2E_BENCH_PATTERN)' \
	KUBE_SSH_E2E_IMAGE=$(E2E_IMAGE) \
	./hack/test-e2e-rootful.sh $(E2E_BENCH_ARGS)

.PHONY: test-e2e-compile
test-e2e-compile:
	go test -tags=integration -run '^$$' ./test/integration
	go test -tags='integration stress' -run '^$$' ./test/integration
	go test -tags=e2e -run '^$$' ./test/e2e

.PHONY: integration
integration: test-integration

.PHONY: e2e
e2e: test-e2e

.PHONY: fmt
fmt:
	gofmt -w ./cmd ./pkg ./apis ./test

CONTROLLER_GEN = $(BIN_DIR)/controller-gen
.PHONY: controller-gen
controller-gen:
	GOBIN=$(abspath $(BIN_DIR)) go install sigs.k8s.io/controller-tools/cmd/controller-gen@v0.19.0

.PHONY: clean
clean:
	rm -rf $(BIN_DIR)
