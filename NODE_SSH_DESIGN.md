# kube-ssh Node SSH Design

Status: proposal. This document specifies SSH access to Kubernetes Nodes through
the kube-ssh gateway.

## Contents

- [Outcome and ownership](#outcome-and-ownership)
- [Non-goals](#non-goals)
- [Architecture](#architecture)
- [Node target and username](#node-target-and-username)
- [Authentication and authorization](#authentication-and-authorization)
- [Gateway-to-node transport](#gateway-to-node-transport)
- [Node host server](#node-host-server)
- [Host process execution](#host-process-execution)
- [Helper on the host](#helper-on-the-host)
- [Deployment and configuration](#deployment-and-configuration)
- [Security model](#security-model)
- [Canonical flow](#canonical-flow)
- [Dependency table](#dependency-table)
- [Facts table](#facts-table)
- [Acceptance scenarios and test seams](#acceptance-scenarios-and-test-seams)
- [Phased delivery](#phased-delivery)
- [Open decisions](#open-decisions)

## Outcome and ownership

A caller connects with a standard SSH client to the kube-ssh gateway and
performs shell, exec, SFTP, SCP, and forwarding operations on one Kubernetes
Node. The session sees the host filesystem, processes, and systemd as a
process running in the host namespaces sees them, without an `sshd`, host
keys, or host login credentials on the Node. Authentication, authorization,
and audit stay in the gateway.

Node SSH is an independent, opt-in capability on both the gateway and the
`kube-ssh-node` DaemonSet. Enabling Node SSH does not force Pod SSH to switch
between `apiserver` and `cri`, does not modify the `Access` CRD, and does not
alter strict-CRI gateway RBAC. Inside `kube-ssh-node`, CRI Pod routes and Host
Node routes are independent roles of the same binary and container. No
per-session container or extra agent is created: each SSH session forks one
host-namespace process from the Node component.

Owners:

- Gateway configuration owns whether Node SSH is enabled, the gateway-wide
  policy limits and defaults, and the shared gateway-to-node connection
  settings.
- Configured gateway-level identity providers own who the caller is; configured
  authorizers own whether that caller may reach a named Node and which
  capabilities it may use.
- The gateway target resolver owns binding the named Node instance.
- The Node component owns its enabled roles (CRI and/or host), SPDY stream
  termination for host routes, and host-namespace process creation and
  termination.
- The node host backend owns translating gateway operations into Node
  component requests; it does not own host process semantics.
- The existing SSH channel state machine owns SSH protocol behavior and stays
  the only owner of shell, exec, PTY, window change, signal, forwarding, and
  extension dispatch.

## Non-goals

- No host `sshd`, host key, `authorized_keys`, `sshd_config`, PAM, login
  accounting, `utmp`/`wtmp`, or `ssh_extension` semantics on Nodes.
- No Linux user login policy or profile environment is reproduced in Phase 1.
  Host processes run as the host root identity and are admitted or rejected by
  gateway authorization.
- No Node-local file transfer server or extension process is required; the
  existing static helper provides SFTP, SCP, dialing, remote forwarding, and
  agent forwarding inside the host namespaces.
- No per-`Access` transport override; Node policies use the dedicated
  cluster-scoped `NodeAccess` CRD rather than namespaced `Access`.
- No general VPN or replacement for SSH Proxy External targets.

## Architecture

```text
SSH client
    -> kube-ssh gateway
       SSH server / gateway identity authentication / target resolution / authorization
       shared SSH channel state machine (extensions explicitly disabled)
       node host backend (gateway side)
    -> shared TLS + gateway-authenticated node client, port 10443
    -> kube-ssh-node (DaemonSet, host role enabled; CRI role independent)
       SPDY stream server + host runner (child in host mount/UTS/IPC/PID/net namespaces)
    -> host filesystem / processes / network
```

Each connection resolves to exactly one target kind. `node` joins the existing
`kube` and `ssh` kinds. The protocol adapter for `node` is the same exec-style
adapter (`podssh`) used for Pod SSH because it already owns the complete
session and channel state machine over a `Backend`. It is not a new SSH
adapter, and it does not route through CRI or the API Server exec path.

For `node` targets, container extensions are explicitly disabled via a protocol
switch (not by passing an empty `ExtensionRoots`, which means helper defaults).
With extensions disabled, the adapter directly rejects unknown channels,
unknown session requests, and unknown subsystems without invoking
`exec-extension`. All other supported operations use the same `Backend`
interface as Pod SSH.

## Node target and username

### A Node is an explicit host target, not a backend pool

Nodes are not replicas of one service. Choosing a random Node, weighting
Nodes, or balancing sessions across Nodes has no meaning for node operations
because the operator must operate one specific machine. There is therefore no
selector, strategy, weight, session affinity, or multi-node target resource
for Node SSH. Each connection names exactly one Node.

Node existence, readiness, and address come from the Kubernetes Node object.
The gateway does not keep a configured Node list and does not treat a missing
or NotReady Node as a reason to choose another one. If the named Node is not
Ready or has no InternalIP, the connection fails. Whether `kube-ssh-node` is
deployed, reachable, and has host mode enabled on that Node is determined when
an operation reaches the Node; any unavailability fails closed with a clear
error without fallback.

### Username locator

The complete SSH username locator grammar is specified in
[pkg/target/README.md](pkg/target/README.md). Node usernames use the top-level
`node+` prefix form, matched before the namespaced `Access` grammar:

```text
node+<nodeName>                direct Node SSH (gateway identity + RBAC/webhook)
node+<nodeAccess>~<nodeName>   Node SSH governed by cluster-scoped NodeAccess
```

The Node locator is recognized only when the username starts with `node+`.
Without `~`, the connection targets `<nodeName>` directly using gateway-level
identity providers and RBAC (`nodes/ssh`) or an authorization webhook. With
`~`, `<nodeAccess>` names a cluster-scoped `NodeAccess` policy that declares
permitted Nodes (`nodeSelector` and/or `nodeNames`, intersected when both are
set), optional local credentials, per-credential capabilities, and session
policy. In both forms `<nodeName>` is preserved verbatim (including dots such
as `cn-hangzhou.192.168.1.10`) and there is no random Node selection.

Examples:

```text
ssh -p 2222 node+worker-1@gateway
ssh -p 2222 node+gpu-ops~worker-1@gateway
ssh -p 2222 node+gpu-ops~cn-hangzhou.192.168.1.10@gateway
```

The username remains a target locator only. It is not a caller identity and
is not a Linux login name. Caller identity comes from the gateway identity
provider that verifies the SSH credential. In Phase 1 the host process runs
as host root; a future Linux user selection belongs on an authorization or
session policy, not in the username.

### Target binding

Add `KindNode = "node"` to `pkg/target` and a `NodeBinding` carrying the Node
name, UID, and InternalIP from the resolved Node snapshot. The binding is
immutable for the connection. The resolver reads the Node from an
informer-backed Node lister; the backend verifies the binding against a live
Node read before each operation and rejects a missing, recreated, or
address-changed Node without falling back to another Node.

## Authentication and authorization

### Identity is independent of the target

Node connections do not use a namespaced `Access` and do not use `Access`
credentials. `Access` credentials stay target-scoped credentials for Pod and
External targets.

When Node SSH is disabled in gateway configuration, any `node+<nodeName>`
locator is rejected during authentication with the same generic
authentication error as an unknown locator so the gateway does not expose a
pre-authentication oracle.

When Node SSH is enabled, a `node+<nodeName>` locator skips `Access` lookup
and authenticates exclusively through gateway-level identity providers: static
authorized keys and static passwords from gateway configuration for bootstrap,
and the authentication webhook for dynamic credentials backed by an external
IAM or identity provider. The `Access` authenticator is skipped and
`Anonymous` authentication is never permitted for Node targets, even when
`Authentication.Anonymous` is enabled globally.

Static credential entries in the gateway configuration are read at process
start and are suitable for bootstrap only. Per-user dynamic credentials,
rotation, and group changes belong to the external identity provider reached
through the authentication webhook.

### Node operations require an explicit authorization decision

Authorization is evaluated for the target resources `targets/node` and
`nodes/<nodeName>` together with the operation attributes. Because there is no
`Access`, `accesspolicy.Authorizer` returns `NoOpinion` for `targets/node`
rather than denying on a missing `Access`, allowing evaluation to continue to
the Node-capable authorizers in the chain:

- Kubernetes RBAC: `SubjectAccessReview` checks the authenticated identity
  against cluster-scoped Nodes. Node SSH maps to `create` on the custom
  `nodes/ssh` subresource (`resource: nodes`, `subresource: ssh`,
  `name: <nodeName>`, `verb: create`). Cluster administrators grant or revoke
  access with `ClusterRole` and `ClusterRoleBinding`, taking effect without
  restarting the gateway.
- The authorization webhook receives the same target resources and operation
  attributes and can enforce finer per-identity, per-Node, per-capability, or
  forwarding-destination policy dynamically at request time.

The gateway-wide policy guards (`Policy.Limits` and `Policy.Defaults`) remain
non-bypassable guards over capabilities and forwarding destinations. Because a
Node connection has no `Access`, session policy resolution uses the gateway
global session policy (`Policy.Defaults` bounded by `Policy.Limits`, including
`Limits.Shells`) for default shell, environment allowlist, idle timeout, and
maximum duration.

`Authorization.AllowAll` must never grant a `targets/node` request, and an
undecided (`NoOpinion`) chain result denies by default. If no Node-capable
authorizer is configured, Node operations are denied.

Denied shell, exec, SCP, and SFTP operations on `node` targets report SSH exit
status `1`, matching Pod SSH behavior.

### Configuration file boundary

The gateway configuration file owns only enablement and global behavior:
whether Node SSH is enabled, the gateway-wide policy defaults and limits, the
shared node connection TLS/authentication settings, and bootstrap static
identity entries if the installation does not use a webhook. It does not
declare Node names, selectors, strategies, per-node credentials, or per-node
capability policies.

Pod SSH transport selection (`apiserver` vs `cri`) remains a gateway-level
deployment setting, independent of Node SSH enablement.

## Gateway-to-node transport

The gateway-to-node endpoint, TLS configuration, gateway authentication
(`kubernetes`, `oidc`, or `signed`), and HTTP/SPDY client setup are extracted
from the CRI Pod transport into a shared node client package, backed by a
top-level shared node transport configuration in gateway options (rather than
nested under `PodSSH`). Both Pod CRI transport and the Node host backend use
this single client implementation for node addressing, certificate
verification, gateway authentication headers or signatures, and stream
negotiation.

The node host backend implements `backend.Backend` on the gateway side:

- `Exec`: sends the argv, stdio, TTY flag, and terminal size queue to the Node
  host exec route.
- `ExecHelper`: sends the helper capability and helper arguments to the Node
  host helper route.
- `PortForward`: asks the Node component to open the selected port in the
  host network context.

The gateway locates the Node by the bound Node name, verifies the Node UID
and InternalIP through a live read, and dials the existing node stream port
(default `10443`). No new listening port, certificate, or credential plane is
added. If `kube-ssh-node` is not running on that Node or host mode is
disabled, the request fails closed with a clear unavailability error.

## Node host server

`kube-ssh-node` supports two independent roles on the existing authenticated
stream listener:

- **CRI role**: serves Pod CRI routes (`/v1/exec/...`, `/v1/helper/...`,
  `/v1/portforward/...`) and requires a reachable CRI v1 Unix socket.
- **Host role** (opt-in, off by default): serves Node host routes and requires
  the Node name (from the Downward API `spec.nodeName`) and a writable host
  directory for helper staging.

Enabling the host role does not require the CRI role or a mounted `/run`
socket; disabling the host role keeps the CRI-only deployment unchanged.
At least one role must be enabled for `kube-ssh-node` to start. `/readyz`
checks only the enabled roles (CRI runtime readiness when CRI role is enabled;
host execution prerequisites when host role is enabled).

Host routes live on the existing authenticated stream listener:

```text
POST /v1/node/{nodeName}/exec
POST /v1/node/{nodeName}/helper/{capability}
POST /v1/node/{nodeName}/portforward
```

Each host route:

1. Runs the existing gateway authentication check.
2. Rejects the request when the host role is disabled.
3. Rejects the request when `{nodeName}` differs from the Node component's own
   Node name.
4. For `/helper/{capability}`, rejects `exec-extension` in addition to any
   unsupported capability.
5. Uses the same stream draining accounting, metrics, and cancellation rules
   as the CRI routes.

Unlike CRI routes—which reverse-proxy a CRI streaming URL—`kube-ssh-node`
terminates the SPDY streams directly for host routes using Kubernetes
`httpstream/spdy` server primitives:

- `exec` and `helper` implement the Kubernetes remotecommand streaming
  protocol (`v4.channel.k8s.io` / `v5.channel.k8s.io`): stdin, stdout, stderr,
  error, and resize sub-streams, with non-zero exit codes encoded as a
  Kubernetes `Status` JSON payload on the error stream so the gateway's
  `remotecommand.NewSPDYExecutor` works unchanged.
- `portforward` implements `portforward.k8s.io` with paired data and error
  sub-streams dialing the requested loopback port in the host network
  namespace.

## Host process execution

The `kube-ssh-node` process itself stays in its container mount/UTS/IPC
namespaces so it can keep serving TLS, CRI (when enabled), certificate
reloads, and helper staging from its own filesystem. Only the child spawned
for an SSH operation enters the host namespaces.

Host mode runs the pod with `hostPID: true` and `privileged: true` (the
container already uses `hostNetwork: true`). Because `hostPID: true` already
places `kube-ssh-node` in the host PID namespace, the host runner enters only
the host mount, UTS, and IPC namespaces via `nsenter -t 1 -m -u -i` (without
`-p --fork`) and executes the target command directly in a dedicated process
group (`Setpgid: true`). Keeping the child directly under `kube-ssh-node`
without an intermediate `--fork` wrapper ensures cancellation reliably
terminates the entire child process group (`SIGTERM`, configured grace period,
then `SIGKILL`) without leaving orphaned host processes.

The container image provides `util-linux` `nsenter` (rather than relying on
BusyBox `nsenter` flags).

Environment isolation:

- The host runner must **never** inherit `kube-ssh-node`'s container
  environment (such as `TLS_CERT_FILE`, `TLS_KEY_FILE`, `NODE_AUTH_*`, or
  `KUBERNETES_SERVICE_*`).
- Every host process starts from a minimal, clean host environment
  (`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
  `HOME=/root`, `USER=root`) before applying gateway-approved SSH environment
  variables.

When `tty=true`, the host runner allocates a PTY, applies initial and
subsequent resize events from the SPDY resize stream, merges stdout/stderr,
and propagates normal exit status back through the SPDY error stream. The host
runner owns process, PTY, and process-group lifecycle; the node HTTP handler
owns only SPDY stream translation.

Phase 1 runs host processes as host root. Supporting a specific Linux user,
host login shell lookup, or systemd session scopes is deferred to Phase 2 and
must not weaken the gateway authorization boundary.

## Helper on the host

SFTP, SCP, non-loopback dialing, remote forwarding, and agent forwarding use
the existing static `kube-ssh-helper` binary and protocol. The Node component
stages a version-matched helper into a dedicated writable `hostPath` directory
mounted into the Node pod at the same absolute path (for example
`/var/lib/kube-ssh/helper`), then executes it in the host namespaces.

Staging requirements:

- The staging directory must not be on a `noexec` mount such as host `/tmp`.
- The directory is created and maintained with root-only permissions (`0700`)
  to prevent tampering or pre-creation by unprivileged host processes.
- Staging writes to a temporary file in the same directory with `0700` mode
  and atomically renames it to the version-hashed filename, then verifies it
  with `version` using the existing manifest and capability contract.

Container extension commands (`exec-extension`) are not provided on host
targets in Phase 1.

## Deployment and configuration

The Helm chart decouples `kube-ssh-node` deployment and its roles from
`PodSSH.Transport`:

- `kube-ssh-node` DaemonSet is rendered whenever either Pod CRI transport is
  enabled or Node SSH host mode is enabled.
- **CRI role**: mounts host `/run` (read-only) and configures CRI socket
  probing. Omitted when Pod SSH uses `apiserver` and only Node SSH is enabled.
- **Host role** (opt-in, off by default):
  - sets `hostPID: true` and `privileged: true` on the node container (the
    target namespace must allow this under Pod Security Admission);
  - injects the Node name from the Downward API `spec.nodeName`;
  - mounts a dedicated writable `hostPath` volume for helper staging at the
    same container and host path.
- **Gateway RBAC and config**:
  - when Node SSH is enabled, the gateway gains `get`/`list`/`watch` on
    cluster-scoped `nodes` for resolution and live binding verification;
  - `pods/exec` and `pods/portforward` permissions remain gated solely by
    `PodSSH.Transport != "cri"`, preserving strict-CRI least privilege;
  - gateway-to-node TLS and authentication configuration are shared across CRI
    and Node SSH without adding a second credential plane.

No host SSH credentials, `authorized_keys`, or host key material are added.

## Security model

Host mode enables `kube-ssh-node` to execute host root processes, so it is
disabled by default and enabled only by explicit deployment configuration.
Because `hostPID` plus mount-namespace entry is host-root equivalent,
`privileged: true` is used explicitly rather than a partial capability set
that provides no real isolation boundary while breaking across AppArmor /
SELinux distributions.

Gateway authorization remains the sole path to host execution:

- Node operations require an explicit `Allow` from Kubernetes RBAC
  (`nodes/ssh` `create`) or the authorization webhook, deny by default, and
  are never granted by `Authorization.AllowAll`.
- Anonymous authentication is never accepted for Node targets.
- No namespaced `Access` can reach a Node because the `node+` locator never
  consults namespaced `Access`. Node authority is strictly a cluster-scoped
  decision: either a cluster-scoped `NodeAccess` policy (`node+<nodeAccess>~<nodeName>`)
  or Kubernetes RBAC (`nodes/ssh`) / external IAM (`node+<nodeName>`).
- The backend binds Node UID, name, and InternalIP and rejects any changed
  binding without fallback; the Node component rejects any route whose
  `nodeName` does not match its own Node name.
- Existing gateway-to-node TLS and authentication modes (`kubernetes`, `oidc`,
  `signed`) remain mandatory on the stream listener.
- Host processes start with a clean host environment and never receive
  `kube-ssh-node` container secrets or configuration variables.
- Gateway audit records target kind `node`, node name, actor identity,
  capability, command or forwarding attributes, and exit status; credentials
  and host process environment values are never recorded.

## Canonical flow

1. The SSH client connects to the gateway and the gateway classifies the SSH
   username as either the namespaced `Access` locator or the `node+<nodeName>`
   locator.
2. For a Node locator, if Node SSH is disabled the gateway rejects
   authentication generically. Otherwise it authenticates through
   gateway-level identity providers (skipping `Access` credentials and
   `Anonymous`) to produce caller identity.
3. The resolver reads the named Node from the Node lister, verifies `Ready`
   and `InternalIP`, and binds Node name, UID, and InternalIP into an
   immutable target snapshot.
4. The gateway builds the global session policy (`Policy.Defaults` bounded by
   `Policy.Limits`), applies connection timeouts, and selects the shared
   `podssh` protocol adapter with extensions explicitly disabled and backed by
   the node host backend.
5. For each channel or request, the gateway evaluates authorization
   (`Policy.Limits` / `Policy.Defaults` guards, `accesspolicy.Authorizer`
   returning `NoOpinion`, then Kubernetes SAR `nodes/ssh` and/or authorization
   webhook, denying on `NoOpinion` and ignoring `AllowAll`) and starts audit
   and metrics.
6. The node host backend verifies the bound Node through a live read, builds
   the authenticated node endpoint via the shared node client, and opens the
   SPDY stream to `kube-ssh-node`.
7. `kube-ssh-node` validates gateway authentication, host-role enablement, and
   its own Node name, then terminates the SPDY stream and runs the host
   process (in clean host env and host mount/UTS/IPC/PID/net namespaces),
   staged host helper, or host loopback dialer.
8. Streams, PTY resizes, cancellation (process-group termination), and exit
   status flow back through the same channels; the gateway records the
   operation outcome and closes the connection when all sessions finish.

There is no intermediate container, host `sshd`, CRI exec, or API Server exec
hop in this flow. Pod and External targets keep their existing flows.

## Dependency table

| New or changed edge | Direction | Reason |
| --- | --- | --- |
| target resolver -> Node lister/informer | resolver reads Kubernetes Node facts | Node existence and address have one authority; no Node list in configuration |
| resolver -> `pkg/target` `NodeBinding` | resolver produces target domain value | One target model owns the bound Node facts |
| gateway -> gateway-level authn chain for Node locators | Node identity skips `Access` and `Anonymous` | Reuse static/webhook identity providers without widening auth surface |
| `pkg/accesspolicy` authorizer -> `NoOpinion` for `targets/node` | Access authorizer does not own Node policy | Let Node requests reach SAR/webhook without breaking Access enforcement |
| `pkg/authz` -> Node `SubjectAccessReview` (`nodes/ssh`) and `AllowAll` node guard | authorizer checks cluster-scoped Nodes | Dynamic RBAC in Kubernetes; deny-by-default for Node targets |
| `pkg/node/client` (shared) <- `pkg/backend/cri` and `pkg/backend/nodehost` | both backends share node transport | One owner for node addressing, TLS, and gateway auth |
| gateway -> `pkg/backend/nodehost` and `podssh` (extensions disabled) | composition root wires adapter and backend | Gateway keeps composition ownership; adapters do not import gateway; gateway does not import `pkg/node` |
| `pkg/node` (`kube-ssh-node`) -> `k8s.io/cri-streaming` SPDY server + `coreos/go-oidc/v3` auth + host runner + host helper manager | node server owns CRI and host roles | Clean process-to-package alignment (`cmd/kube-ssh-node` -> `pkg/node`) with zero pty/nsenter leakage into gateway |

The new edges point from the composition root and policy adapters toward
lower-level owners. No new edge points from a protocol adapter into `gateway`.

## Facts table

| Fact | Owner | Readers | Mutation path |
| --- | --- | --- | --- |
| Node SSH enablement and gateway global policy/session defaults | Gateway configuration | authn gate, session policy, authorization guards, protocol selection | Static configuration at startup |
| Pod SSH transport mode (`apiserver` / `cri`) | Gateway configuration | Pod backend construction, Chart RBAC | Static configuration at startup; independent of Node SSH |
| Caller identity for a Node connection | Gateway-level identity providers (static entries or authn webhook) | authorizer, audit | Credential verification per connection; static restart-bound, webhook dynamic |
| Node authorization decision | Configured authorizer (Kubernetes RBAC `nodes/ssh` or authz webhook) | operation authorization, audit, metrics | Evaluated per operation; no local mutable copy |
| Node name selected by the SSH username | Node locator parser | resolver, audit | Immutable for connection |
| Node existence, readiness, and address | Kubernetes Node objects | resolver, backend | Kubernetes Node writes; derived read only |
| Bound Node name, UID, InternalIP for a connection | Resolver target snapshot (`target.NodeBinding`) | backend, authorization, audit | Created once at resolution; immutable for connection |
| Gateway-to-node endpoint, TLS, authentication mode | Shared node client configuration | Pod CRI transport, Node host backend | Gateway static configuration only |
| Node component Node name and enabled roles (CRI / host) | `kube-ssh-node` startup configuration | route dispatch, `/readyz` | Process configuration; immutable while running |
| Staged host helper binary and manifest | Node host helper manager | host helper routes | Single atomic write-and-verify path with version-keyed cache |
| Host process, PTY, process group, and SPDY streams | Node host server / host runner per session | stream handlers, cancellation path | Created per request, terminated by session/connection end |
| Operation and exit audit facts | Gateway audit recorder | audit sink | One record path from operation completion |

## Acceptance scenarios and test seams

1. Username `node+worker-1` resolves exactly `worker-1` when the Node exists,
   is Ready, and has an InternalIP; a missing or NotReady Node or a Node
   without InternalIP fails without selecting another Node. Bare `node` and
   empty `node+` are rejected. Username `node.team.access` still resolves
   through the existing namespaced `Access` grammar.
2. When Node SSH is disabled on the gateway, `node+worker-1` fails with the
   same generic authentication error as an unknown locator.
3. Replacing the Node or changing its InternalIP between resolution and
   operation causes a rejection; no operation reaches the old or new Node by
   fallback.
4. Shell with PTY, exec with stdin/stdout/stderr and exit status, window
   resize, and cancellation all complete through the shared `podssh` adapter
   and the node host backend. Cancellation terminates the host process group,
   and host processes do not inherit `kube-ssh-node` container environment
   variables.
5. SFTP, SCP, local forwarding to a host service, remote forwarding, and
   agent forwarding work through the staged helper on the host. Extension
   channels, unknown session requests, and unknown subsystems are rejected
   directly by the adapter, and `exec-extension` is rejected by the node host
   route.
6. CRI role and host role operate independently on `kube-ssh-node`: with host
   mode disabled, host routes are rejected while Pod CRI routes keep working;
   with CRI mode disabled and host mode enabled, host routes work without a
   CRI socket. A request whose `nodeName` differs from the Node component's
   name or lacks valid gateway authentication is rejected.
7. Node authentication uses gateway-level identity providers without an
   `Access` lookup: a configured static key or authentication webhook identity
   can authenticate `node+worker-1`; an `Access`-only credential cannot be
   used, and `Anonymous` is rejected even when enabled globally.
8. Node authorization requires an explicit `Allow` from Kubernetes RBAC
   (`nodes/ssh` `create`) or the authorization webhook: `accesspolicy.Authorizer`
   returns `NoOpinion`, and no authorizer, an omitted decision, or
   `Authorization.AllowAll` all deny Node operations; global capability,
   forwarding, and shell guards still apply, and denied shell/exec/SCP/SFTP
   operations return SSH exit status `1`.
9. Audit records target kind `node`, node name, actor identity, capability,
   command or forwarding attributes when applicable, and exit status; no
   credential material or host environment values are recorded.

Test seams:

- Node resolver and locator tests use a fake `NodeLister`; existing namespaced
  `Access` resolver tests remain unchanged, including `node.team.access`
  staying an `Access` locator.
- Authentication tests verify that a Node locator skips `Access` lookup,
  rejects `Anonymous`, rejects when Node SSH is disabled, and accepts static
  and webhook identities; authorization tests verify `accesspolicy.Authorizer`
  returning `NoOpinion`, Node `SubjectAccessReview` (`nodes/ssh`), webhook
  decisions, deny-by-default, and `AllowAll` rejection.
- Node host backend tests use a fake node client/transport to verify endpoint
  construction, live Node verification, and rejection of changed bindings.
- Node host server tests inject a fake host runner to verify SPDY stream
  framing, route validation, disabled-host-mode rejection, `exec-extension`
  rejection, cancellation, and exit status propagation without touching real
  host namespaces.
- Shared node client tests cover TLS, gateway authentication modes, and
  endpoint binding for both CRI and host callers.
- Integration/e2e tests require a privileged test node and verify a host
  process sees the host filesystem and host processes, starts with a clean
  host environment, terminates its process group on cancel, writes files to
  the host via SFTP/SCP, and completes host forwarding. Unit tests must not
  require privileged host namespaces.

## Phased delivery

Phase 1:

- Node locator parsing (`node+<nodeName>` and `node+<nodeAccess>~<nodeName>`),
  explicit-Node resolution and binding with Node informer support;
  cluster-scoped `NodeAccess` CRD, policy cache, authenticator, authorizer,
  resolver, and status controller; direct Node authentication through
  gateway-level identity providers (excluding namespaced `Access` and
  `Anonymous`); explicit Node authorization through Kubernetes RBAC
  (`nodes/ssh`) and the authorization webhook with deny-by-default and
  `AllowAll` guard; session policy and audit target recording for Node
  sessions.
- Shared gateway-to-node client extraction and top-level node transport
  options; Pod CRI transport behavior and strict-CRI RBAC unchanged.
- Node host backend implementing `backend.Backend`.
- `kube-ssh-node` independent CRI and host roles: authenticated host routes,
  SPDY server termination, host namespace child execution with clean host
  environment and process-group cleanup, atomic root-only host helper staging,
  and host port forwarding.
- Gateway protocol selection for `node` using `podssh` with extensions
  explicitly disabled.
- Container image update (`util-linux` `nsenter`), Chart independent
  `kube-ssh-node` / host-mode switches, Node RBAC, and deployment
  documentation.

Phase 2:

- Linux user identity mapping and host `passwd`/login-shell resolution if
  required.
- systemd scope or cgroup accounting and limits for host sessions.
- Node replacement, certificate rotation, and host-mode readiness hardening
  based on integration findings.
- Optional relay to a host `sshd` through the same node channel if PAM,
  `authorized_keys`, or `sshd` configuration parity becomes a hard
  requirement.

## Open decisions

1. **Namespace entry implementation**: invoke `util-linux` `nsenter` in the
   node image (recommended for simplicity and debuggability) or use a Go
   re-exec helper calling `setns(2)` directly to keep the image free of extra
   packages. Smallest compliant alternative: `util-linux` `nsenter` validated
   in a privileged integration test.
2. **Host process identity**: root-only in Phase 1 (recommended) or map a
   credential to a Linux user on the host. Smallest compliant alternative:
   root-only, with gateway authorization as the boundary and identity mapping
   deferred to Phase 2.

The full `sshd`-equivalence route (PAM, `authorized_keys`, login accounting,
`sshd` configuration) remains a separate optional design layered on this node
channel; it is not part of Phase 1.
