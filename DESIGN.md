# kube-ssh Design

## Contents

- [Overview](#overview)
- [SSH capability matrix](#ssh-capability-matrix)
- [Core capabilities](#core-capabilities)
- [Standard SSH client compatibility](#standard-ssh-client-compatibility)
- [Container helper](#container-helper)
- [Host keys](#host-keys)
- [Authentication and authorization](#authentication-and-authorization)
- [Extension points and configuration](#extension-points-and-configuration)
- [Audit](#audit)
- [Deployment and high availability](#deployment-and-high-availability)
- [Observability](#observability)
- [Project structure](#project-structure)
- [Implementation stack](#implementation-stack)
- [Risks](#risks)

## Overview

Business Pods usually do not run `sshd`, and organizations should not add
`sshd`, host keys, `authorized_keys`, or PAM configuration to every workload
image just to enable SSH access. In its default mode, kube-ssh terminates the
SSH protocol at the gateway and maps SSH sessions to the Kubernetes `exec` and
`port-forward` APIs.

```text
External SSH client
    -> kube-ssh gateway (SSH server + authentication / authorization / audit)
    -> Kubernetes API Server -> kubelet
    -> target Pod / container (exec / port-forward)
```

Kubernetes exec has three practical advantages over a workload-local `sshd`:

- The new process runs inside the container's cgroup, namespace, and filesystem
  view and inherits the container spec environment, including device-plugin
  variables for GPUs and RDMA devices.
- Authentication, authorization, and audit stay in the gateway instead of
  spreading across every Pod.
- The workload image does not need `sshd`, host keys, or PAM, and the Pod does
  not need a separate SSH network entry point.

### Goals

- External users connect with a standard SSH client and install no custom
  client software.
- Business Pods do not need a built-in `sshd`.
- A reachable target that already runs a complete `sshd` is proxied through the
  same gateway without changing the proxy semantics based on its location.
- Authentication, authorization, and audit are centralized in the gateway.
- Selected Pod operations create processes through the configured Pod backend
  (`pods/exec` through the API Server or CRI v1 streaming) and inherit the
  container spec environment.
- Interactive sessions, command execution, file transfer, and port forwarding
  follow OpenSSH server behavior and error semantics where the underlying API
  allows it.
- The SSH capability boundary is explicit. kube-ssh does not attempt to emulate
  a complete Linux host.

### Non-goals

- kube-ssh does not implement every OpenSSH server extension.
- `ssh_extension` is not part of the default capability set. It stays disabled
  until policy explicitly enables it.
- kube-ssh does not run an additional long-lived daemon in every business Pod.
- kube-ssh is not a general-purpose VPN or a full network proxy.
- kube-ssh does not reproduce Linux PAM, systemd, login shell, `utmp`/`wtmp`, or
  other host-level behaviors.

### Architecture

```mermaid
flowchart LR
    client[Standard SSH client]

    subgraph gateway[kube-ssh gateway]
        ssh[SSH server\nhost key / auth / protocol dispatch]
        resolver[Target resolver]
        authz[Authorizer]
        podssh[Pod SSH\nprotocol adapter]
        backend[Pod backend\noperation / helper semantics]
        apitransport[API Server transport]
        critransport[CRI transport]
        sshproxy[SSH proxy\nprotocol proxy]
        audit[Audit recorder]
    end

    subgraph policy[Policy and extension plane]
        crd[Kubernetes CRD\npolicy / profile / identity binding]
        hook[External hook\nIAM / MFA / approval / routing]
        static[Static config]
    end

    subgraph k8s[Kubernetes control plane]
        apiserver[API Server]
        sar[SubjectAccessReview]
    end

    subgraph nodepath[Node runtime path]
        node[kube-ssh-node\noptional DaemonSet]
        kubelet[kubelet]
        runtime[container runtime]
        pod[Target Pod / container]
        helper[optional helper\nfile transfer / forwarding / extensions]
    end

    upstream[Upstream sshd\nPod or other host]
    sink[Audit sink\nstdout JSON]

    client <-->|SSH protocol| ssh
    ssh --> resolver
    ssh --> authz
    resolver <-->|target policy| crd
    resolver <-->|target decision| hook
    resolver <-->|fallback| static
    authz <-->|policy| crd
    authz <-->|dynamic decision| hook
    authz --> sar
    sar --> apiserver
    ssh --> podssh
    podssh --> backend
    ssh --> sshproxy
    sshproxy -->|restricted dial + SSH| upstream
    backend --> apitransport
    backend --> critransport
    apitransport <-->|exec / portforward| apiserver
    critransport -.->|TLS + OIDC / signature\nCRI transport| node
    node -->|CRI v1 streaming| runtime
    apiserver --> kubelet
    kubelet --> runtime
    runtime --> pod
    pod --> helper
    ssh --> audit
    resolver --> audit
    backend --> audit
    authz --> audit
    audit --> sink
```

### Module responsibilities

**kube-ssh gateway**

| Module | Responsibility |
| --- | --- |
| SSH server | Owns the host key, SSH handshake, authentication method negotiation, and the per-connection protocol adapter selection. The selected adapter owns the channel and request state machine. This is the only externally exposed entry point. |
| Target resolver | Resolves a connection to a concrete target from the Access named by the SSH username, the authenticated identity, source IP, and Access policy. It also derives the default shell, capability switches, and session affinity. A Pod target binds namespace, Pod, container, and the Access; an External target binds an Access and an endpoint. |
| Authorizer | Decides independently for each SSH channel whether the authenticated principal may perform that operation (`shell`, `exec`, `sftp`, port forwarding, and so on) against the target. It can call Kubernetes SubjectAccessReview or an external system. |
| Pod backend | Owns Pod operation and helper semantics. The API Server transport uses `pods/exec` and `pods/portforward`; the CRI transport connects to the node data plane and uses CRI v1 streaming. |
| SSH proxy | Establishes one SSH transport with gateway-owned upstream credentials and proxies channels and requests in both directions within the inbound connection. The dial address comes only from the resolved External endpoint. |
| Audit recorder | Collects authentication, authorization, channel lifecycle, exec command, and forwarding traffic events, writes structured logs, and forwards events to the audit sink. |

**Policy and extension plane**

| Module | Responsibility |
| --- | --- |
| Kubernetes CRD | Defines Pod selectors, credentials, containers, session settings, and capability policy with the workload-local `ssh.xiaoshiai.cn/v1, Kind=Access` resource. The gateway watches it through an informer and applies changes without a restart. |
| External hook | An HTTP webhook provides external authentication and dynamic authorization. |
| Static config | Local YAML configuration with no external dependency, intended for development and minimal deployments. |

**Kubernetes control plane and node runtime path**

| Module | Responsibility |
| --- | --- |
| API Server and SAR | Serves Pod, Access, and Secret watch/get requests and SubjectAccessReview calls. Only the API Server transport data path uses `pods/exec` and `pods/portforward`. |
| kubelet and container runtime | Creates the exec process or port-forward channel inside the target container namespace and inherits the container spec cgroup, network namespace, and environment. |
| Optional helper | `kube-ssh-helper`, injected into the target container through `/tmp` on demand, provides SFTP, SCP, network dialing, remote forwarding, agent forwarding, and container extension hosting. |

### Data plane layers

The data plane has two orthogonal layers. After authentication and target
resolution, `sshprotocol.ConnectionProtocol` selects one protocol adapter for
the entire inbound connection: Pod SSH or SSH Proxy. Every subsequent channel,
global request, and connection close goes to that adapter; dispatch does not
switch on target kind again.

`podssh` owns the complete Pod SSH channel and request state machine,
session and forwarding semantics, and per-connection resources. It enters the
Pod backend layer, where deployment configuration selects the API Server or CRI
transport. `sshproxy` owns the complete lifecycle of one upstream SSH
connection: dialing, protocol proxying, and resource cleanup. It does not
implement the per-operation `Backend` interface and never enters the Kubernetes
exec or CRI path. Both adapters request authorization and record audit and
metrics through an operation callback seam and do not depend on `gateway`
implementation types or handlers.

`podssh.serverSession` owns one SSH session: request decoding, the accepted
operation, its request listeners, and the session channel. It reads the
command, environment, and PTY directly and runs the backend operation, so no
shared session interface sits between the protocol adapter and the backend.

Each session derives its own cancellation scope from the connection context.
The request loop records parameters and starts one operation task. When the
session ends, the session cancels the operation, stops its request listeners,
closes the window queue, and waits for its tasks without cancelling other
sessions on the same connection. A stopped listener stops accepting; the
connections it already accepted drain until they close or the connection ends.


Requests use complete structured decoding, and malformed payloads are
rejected. The window queue keeps only the latest size so resize delivery cannot
block the request loop. The Pod backend has no signal or break operation and
rejects those requests.

The gateway publishes the authenticated identity, target, and protocol as one
snapshot. Operations and audit readers consume the same snapshot. The
connection owner cancels the context, closes the transport, releases the
protocol adapter, waits for channel handlers, and then records
`connection.end`. Audit no longer depends on a `net.Conn.Close` callback.

### Node data plane

High-traffic deployments can switch the Pod transport to strict CRI mode. The
gateway resolves the Pod UID, NodeName, and HostIP, connects over TLS to the
`kube-ssh-node` DaemonSet on that node, and the node component calls CRI v1
through the local Unix socket to obtain the exec or port-forward streaming URL
and proxy the SPDY stream. The Pod UID is bound during SSH target resolution.
The node component accepts only the single Ready sandbox and single Running
container recorded in CRI, which prevents a same-name Pod recreation from
silently changing the target.

CRI mode does not fall back to API Server streaming on failure. The API Server
handles only control-plane and authorization traffic, so the gateway
ClusterRole does not need `pods/exec` or `pods/portforward`. The node component
holds the CRI socket and is a highly privileged node-level component. Restrict
its Secret access and network entry points and limit who may change the
DaemonSet. The node component loads its server certificate dynamically, so new
connections use a rotated certificate without restarting the DaemonSet.

The gateway proves its identity to nodes with the `kubernetes`, `oidc`, or
`signed` mode. Deployment configuration selects the mode explicitly; the
gateway does not negotiate or downgrade it. `kubernetes` is an in-cluster
shortcut for `oidc` and uses the cluster JWKS endpoint and a fixed audience by
default. `oidc` verifies the JWT issuer, audience, subject, and JWKS signature.
`signed` verifies an Ed25519 signature over the method, RequestURI, key ID,
timestamp, and nonce. TLS provides confidentiality and server authentication;
an authentication adapter establishes client identity, and operations do not
maintain separate authentication paths.

**Audit sink**: receives structured events from the audit recorder. The current
implementation writes JSON to stdout.

## SSH capability matrix

| Capability | SSH mechanism | Typical command | Support level |
| --- | --- | --- | --- |
| Interactive terminal | `session` + `pty-req` + `shell` | `ssh pod` | Required |
| Single command | `session` + `exec` | `ssh pod cmd` | Required |
| Window change | `window-change` | resize | Required |
| Environment variables | `env` request | `SendEnv` / `SetEnv` | Allowlist-controlled |
| Signals | PTY byte stream or `signal` request | Ctrl-C | Required with a PTY; best effort without one |
| Exit status | `exit-status` | — | Required |
| SFTP | `subsystem sftp` | `sftp pod` | Recommended |
| SCP | `exec scp` | `scp file pod:/tmp` | Compatibility |
| Local forwarding to the Pod itself | `direct-tcpip` | `ssh -L` | Recommended |
| Local forwarding to other addresses | `direct-tcpip` + helper | `ssh -L svc:port` | Optional |
| Dynamic forwarding | `direct-tcpip` + SOCKS | `ssh -D` | Supported, subject to capability and target policy |
| Remote forwarding | `tcpip-forward` + helper + `forwarded-tcpip` | `ssh -R` | Optional, authorized |
| Agent forwarding | `auth-agent-req@openssh.com` + `auth-agent@openssh.com` | `ssh -A` | Supported with the `agent_forward` capability |
| X11 forwarding on a Pod | `x11-req` + `x11` + container extension | `ssh -X` / `ssh -Y` | Optional; requires a container `requests/x11-req` extension and `ssh_extension` |
| X11 forwarding on External targets | `x11-req` + `x11` passthrough | `ssh -X` / `ssh -Y` | Optional; requires `ssh_extension` |
| SSH proxy protocol extensions | Unknown channel or request | Vendor extension | Passed through only when `ssh_extension` is explicitly allowed |

**Compatibility principles**

- Supported requests follow OpenSSH success, failure, and close ordering.
- Unsupported or unauthorized requests are rejected explicitly. For example, a
  Pod `x11-req` without `ssh_extension` fails instead of being accepted
  silently.
- Targets are resolved per connection after authentication. Each operation on
  the connection evaluates authorization, resource limits, and audit
  independently.
- Security decisions do not depend on a hostname supplied by the SSH client.

## Core capabilities

### Interactive shell

An external user runs `ssh default.nginx.app@kube-ssh`. The gateway processes
the connection as follows:

1. Complete the SSH handshake, locate the Access named by the SSH username,
   authenticate the user, resolve the target Pod from that Access, and
   authorize the operation.
2. Inject `env` requests subject to the allowlist. Record the terminal type and
   size from `pty-req` and add `TERM` to the exec environment.
3. On `shell`, call Kubernetes `pods/exec` with `TTY: true`, connect
   stdin/stdout, and translate `window-change` into a `TerminalSizeQueue`.
4. Map the exec exit code to SSH `exit-status` and close the channel.

The effective session policy selects the shell; the built-in default is
`/bin/sh`. The gateway does not probe for or fall back to another shell in the
container.

### Command execution

An `exec` request runs through `sh -c '<user command>'` to preserve pipeline and
redirection semantics. The original command string is recorded in audit.

- When the client requested a PTY (`ssh -tt`), the gateway sets `TTY: true` and
  stdout and stderr are merged.
- Otherwise the gateway sets `TTY: false` and sends stderr over SSH extended
  data, matching non-interactive native SSH behavior.

The command string is passed to exec as an argument. The gateway does not parse
or expand it locally.

### PTY, resize, and exit status

- With `TTY: true`, Kubernetes merges stdout and stderr, matching a real PTY.
- Kubernetes exec has no complete mapping for the SSH `signal` request. In PTY
  mode, Ctrl-C and similar input act through the byte stream. Without a PTY,
  signal handling is best effort: close the stream or abort the exec.
- The exit code must be parsed from the error returned by `remotecommand`. A
  stream that ends normally is not automatically success. When no exit code is
  available, return a generic non-zero status and record the reason in audit.

### SSH environment requests

- Client environment variables are controlled by the effective intersection of
  global defaults, global limits, and the Access session allowlist. The
  built-in defaults and limits are `*`.
- Production deployments can narrow the allowlist to required variables such as
  `LANG`, `LC_*`, and `TERM_PROGRAM`.
- The agent forwarding lifecycle always owns `SSH_AUTH_SOCK`; clients cannot
  override it.
- Audit records accepted and rejected environment keys and does not record
  sensitive values.

### SFTP and SCP

The helper's `sftp` command provides the SFTP server inside the target container.
The gateway authorizes `sftp`, launches that command, and relays its stdio.
File-level authorization comes from the container user and filesystem
permissions inherited by the helper process.

SFTP does not require an OpenSSH `sftp-server` in the target container.
OpenSSH `internal-sftp` is an `sshd` feature and is unavailable in business
containers without `sshd`.

Legacy SCP is an `exec scp -t` or `scp -f` protocol. kube-ssh does not require a
`scp` binary in the target container; the helper provides the legacy sink or source protocol. The gateway parses the exec command, authorizes
`scp`, and runs the helper `scp` command over stdio. Newer OpenSSH
`scp` clients use SFTP by default and follow the built-in SFTP path.

### Local port forwarding

**Case A: access a port on the target Pod** (recommended and allowed by
default)

On `direct-tcpip`, call Kubernetes `pods/portforward` and bridge the SSH channel
with the port-forward stream.

**Case B: access other addresses through the Pod network view** (requires
explicit enablement and a separate authorization decision)

Start the helper `dial` command in the target container. The helper sends the
connection result before the gateway confirms the SSH channel, then proxies the
TCP socket over stdio. See
[Container helper](#container-helper).

**Policy constraints**

- Policy can restrict destination host, port, namespace, Pod labels, Service
  DNS suffix, and CIDR.
- Each `direct-tcpip` channel is one independent connection. A failed open
  returns an appropriate SSH open failure reason, such as administratively
  prohibited or connect failed.
- `localhost` and `127.0.0.1` refer to the Pod in Case A. Document this clearly
  so users do not misread the destination.

### Dynamic forwarding

SOCKS negotiation happens in the SSH client. The server receives a series of
`direct-tcpip` channels, so dynamic forwarding reuses the Case B built-in dial
path: each non-loopback channel starts one helper `dial` command.

When `local_forward` is enabled:

- A separate authorization decision is required; `pods/exec` permission does
  not automatically allow forwarding.
- Audit destination address, port, byte count, and duration for each connection.
- Enforce connection count, rate, idle time, and total session duration limits.

### Remote port forwarding

Remote forwarding is an authorized optional capability. kube-ssh exposes a Pod
or container as the target rather than the gateway host, so `ssh -R` listens
inside the target container:

```text
Pod or container process
    -> helper forward command listens on the requested address
    -> yamux stream over that helper exec
    -> kube-ssh gateway
    -> SSH forwarded-tcpip channel
    -> SSH client
    -> local target host:port
```

The gateway does not implement `ssh -R` by listening in the gateway process.
That would expose the gateway entry point and diverge from the "SSH into a
container" model. Without authorization or an available helper, the
`tcpip-forward` global request fails.

When enabled:

- Authorize `tcpip-forward` separately. Policy restricts the in-Pod bind host,
  bind port, source addresses, connection count, idle time, and total duration.
- The kube-ssh core does not hard-code bind host restrictions. Once remote
  forwarding is allowed, the helper binds the requested address in the Pod. The
  authorizer evaluates `0.0.0.0`, Pod IPs, port ranges, and source restrictions
  from the bind host, bind port, and target Pod policy.
- Support `cancel-tcpip-forward`; cancellation closes the listener; established streams drain.
- Support remote port `0` and return the actual port in the `tcpip-forward`
  success payload.
- Record every in-Pod inbound connection with bind address, source address,
  duration, byte count, and close reason.
- Close the in-Pod listener when the gateway connection ends or the helper
  exits. Remote forwarding does not provide persistent exposure; use a
  Kubernetes Service, Ingress, or Gateway API for long-lived exposure.

### Agent forwarding

The client agent request is authorized through the `agent_forward` capability.
After authorization, the helper provides a temporary agent socket inside the
target container, and the gateway maps each socket stream to an OpenSSH
`auth-agent@openssh.com` channel. Session close removes the socket, and active streams drain. Connection close
ends the helper and its streams. The gateway does not copy or persist client private keys.

### Container extensions and X11 forwarding

Pod SSH routes non-built-in session requests, subsystems, and channels through
the container extension mechanism. Each entry maps to an executable under the
configured extension roots and starts through `kube-ssh-helper exec-extension`.
External entries negotiate `stdio` or `yamux` on startup. `stdio` carries the
operation directly and cannot open reverse channels; `yamux` uses one
operation-scoped session over exec stdio for channels, requests, and
subsystems that need reverse streams.
`ssh_extension` is disabled by default. Once enabled, policy can authorize
individual entries through `Attributes.Path` and `Attributes.Extra`.
Kubernetes SAR maps Pod extensions to `pods/exec` (`create`). The complete
contract is in [EXTENSION_DESIGN.md](EXTENSION_DESIGN.md).

X11 forwarding is one instance of the mechanism:

- **Pod SSH**: `x11-req` routes to `requests/x11-req`. The extension decodes the
  cookie and screen, listens on container loopback `127.0.0.1:6010-6063`,
  writes a private Xauthority file, and returns `DISPLAY` and `XAUTHORITY`
  environment overrides. When an application connects to the listener, the
  extension asks the gateway to open a standard server-initiated `x11` channel
  using a reverse yamux stream. When the session ends, the gateway half-closes
  the setup stream; the extension stops accepting connections and
  removes Xauthority. Open channels continue until they close or the connection
  ends.
- **External Access**: the gateway passes `x11-req` and `x11` channels to the
  upstream `sshd` as unknown extensions. `ssh_extension` is the only
  authorization required. The upstream server owns display, cookie, and
  Xauthority behavior.

Cookies, extension payloads, and Xauthority content never enter audit, logs, or
metrics. Pod extension operations record only the channel, request, or
subsystem entry, authorization decision, exit code, and byte counts.

## Standard SSH client compatibility

kube-ssh does not implement a vendor-specific protocol for particular IDEs or
clients. A client that uses standard SSH capabilities is handled as an SSH
server would handle it:

- Interactive terminals use `session` + `pty-req` + `shell`.
- Command execution uses `session` + `exec`.
- File access uses `subsystem sftp` or legacy `scp`.
- Port forwarding uses `direct-tcpip`.

Whether a development tool works end to end depends on the standard SSH
capabilities it uses and the target container's own capabilities. kube-ssh does
not emulate missing user-space tools such as `bash`, `tar`, `cat`, `mkdir`,
`chmod`, or `uname`, and it does not guarantee that the target `HOME` is
writable. Missing tools, read-only filesystems, and restricted outbound
networking belong to the image, Pod mounts, or platform policy.

When target resolution can match multiple Pods, `target.Resolver` can apply
session affinity so one user and one target selector stay on the same Pod
during an active window. This behavior belongs to target resolution policy and
is not client-specific logic.

## Container helper

**Core constraint**: business images and Pod specs do not preinstall the helper.
Teams should not add binaries, init containers, sidecars, or Deployment changes
to enable SSH access.

The minimum capability set (interactive shell, exec, resize, exit status, and
Pod-local port forwarding) requires no helper because Kubernetes exec and
portforward provide those operations. File transfer uses the helper so the
target image does not need OpenSSH tools.

The helper provides only capabilities that the Kubernetes APIs cannot express
directly:

- Access arbitrary addresses through the Pod network view (`ssh -L` to a Service
  DNS name or `ssh -D`).
- Listen for remote forwarding inside the Pod network namespace (`ssh -R`).
- Provide a temporary SSH agent socket inside the Pod.
- Host container extension processes from the configured extension roots
  (`ssh_extension`, the transport for X11 and similar capabilities).

`sftp-server` and `scp` are no longer target-container dependencies. The helper
provides SFTP and SCP inside the target container.

### Helper commands

The helper is one static binary. `sftp` and `scp` serve their native stdio
protocols. `dial` sends a readiness reply and relays TCP over stdio. `agent` and
`forward` use one yamux listener each. `exec-extension --kind KIND --name NAME`
negotiates `stdio` or `yamux` with the external entry as described in
[EXTENSION_DESIGN.md](EXTENSION_DESIGN.md).
The gateway verifies the helper build and command capabilities with `version`.

### Distribution

The design assumes zero intrusion into business workloads: Pod specs stay
unchanged, images stay unchanged, the helper appears on demand during a
session, and it is cleaned up afterward.

**Primary path: `/tmp` injection (recommended default)**

The API Server transport injects the helper through `pods/exec`. The CRI
transport asks `kube-ssh-node` on the node to inject a same-architecture helper
from the same image through CRI exec. Both paths run `version` to establish
identity and capability agreement. The helper process ends with the session,
and the versioned binary is cached by container ID for later sessions. Injection
does not modify the Pod spec and does not require `pods/ephemeralcontainers`
permission.

Execution flow:

1. Stream the binary to `/tmp/kube-ssh-helper-<version>` through exec stdin
   (`sh -c "cat > /tmp/..."`).
2. Run helper `version` and verify the version, commit, protocol version, and
   required capabilities.
3. Run the helper (`chmod +x` and start it) bound to the current session.
4. Terminate the helper when the session ends. The binary is cached by target
   and version; a new version uses a new path.

**Constraint**: `/tmp` must be writable. Most containers with
`readOnlyRootFilesystem: true` still mount a writable `/tmp` through an
`emptyDir`. A container without any writable path cannot use helper injection
and cannot support capabilities that need filesystem writes. Solve writability
at the platform layer instead of switching to an ephemeral container.

**Optional platform optimizations** (not capability prerequisites)

| Mode | Applicable scenario |
| --- | --- |
| Helper baked into the workload image | The image already contains the helper; injection latency disappears |
| initContainer writes a shared emptyDir | Platform-managed Pods can preinstall the helper in a shared volume |
| Long-running sidecar | Platform-managed Pods whose spec may change |
| Ephemeral container | Only edge cases where networking is the sole requirement and the target filesystem is fully read-only; unsuitable for any operation that needs target filesystem access |

### Target container selection

When a Pod has multiple containers (a main container plus sidecars),
`pods/exec` requires a container name, so kube-ssh must determine the target
container first.

Every target comes from an Access. The SSH username locates the Access:
`namespace.access`, optionally refined inside that Access with `~pod` or
`.container`.

- The resolver matches the complete `namespace.access` prefix and then
  interprets the suffix against the Pods or endpoints the Access selected.
- An Access name may contain `.` without ambiguity because the boundary comes
  from the complete Access name, not from a fixed number of SSH username
  segments.
- A username that names no Access cannot authenticate; there is no direct Pod
  target outside an Access.

An explicit container must be a regular container of the selected Pod. When the
container is omitted, the resolver uses the
`kubectl.kubernetes.io/default-container` annotation. Without the annotation it
uses `pod.spec.containers[0]`. Init containers and ephemeral containers are
never selected.

The final container is part of the target identity and must enter authorization
attributes, SAR and webhook requests, and audit events. Helper injection and
shell or exec must use the same final container.

**Effect on helper injection**: `/tmp` injection and exec target the same
selected container, so the helper and the user shell share the same network
namespace and filesystem view.

### Security requirements

- The helper exposes the minimum capability set. It does not provide a shell,
  run arbitrary commands, or read arbitrary files.
- The gateway generates subcommands and arguments. User strings are never
  concatenated into commands.
- The helper verifies its build identity through version and commit ID and
  validates the protocol version and required capabilities.
- Under `/tmp` injection the helper inherits the target container user,
  capabilities, seccomp, AppArmor, SELinux, and filesystem security context. The
  gateway cannot raise or lower those attributes independently.
- Only the optional ephemeral-container mode allows a separate, smaller
  security context for the helper.
- Every logical stream is bound to an SSH connection ID, operation ID, target
  address, and audit event.
- The protocol enforces timeouts, a maximum frame size, flow control, and
  connection limits.
- Helper network destinations are subject to authorization. Running inside the
  Pod does not grant unrestricted dialing.

## Host keys

- kube-ssh loads a stable host key from a local file, for example a private key
  mounted into the gateway container and referenced by `--host-key-file`.
- Kubernetes deployments can mount that file from a Secret. Multiple gateway
  replicas mount the same Secret to keep the key stable for one entry point.
- Without a configured host key, the SSH server can use an ephemeral key. This
  is suitable only for development. Production entry points should provide a
  stable host key so clients do not repeatedly warn about a changed key.
- kube-ssh does not implement complex rotation. The deployment system updates
  the mounted file and rolls the gateway when rotation is required.
- `ed25519` is supported, with `rsa-sha2-*` compatibility where needed.

## Authentication and authorization

### Authentication

The gateway owns the SSH protocol authentication state machine. Providers
verify credentials and map identity. The authorization layer then decides
access.

SSH has no reliable, client-compatible field dedicated to the kube-ssh target.
kube-ssh therefore defines the SSH username as the Access locator, not as a
human identity field. Common forms are `namespace.access`,
`namespace.access.container`, `namespace.access~pod`, and
`namespace.access~pod.container`.

```text
Authenticate(ctx, request) -> identity, result
```

Base methods are password authentication and public key authentication.

The gateway `authentication.methods` setting allows `publickey` and `password`
by default. The `none` probe always offers the same configured methods for every
SSH username; it never reveals whether an Access exists or which credential
types that Access declares. After the client sends a credential, the gateway
locates the Access named by the username and verifies the credential only for
an existing Access. A username that names no Access fails as a generic
authentication error, indistinguishable from a bad credential.

The client first sends a `none` query for authentication methods.
`NoClientAuthCallback` returns the callbacks allowed for this connection through
`PartialSuccessError.Next` and does not report a successful login. This uses the
dynamic authentication mechanism in `x/crypto`; a client that skips the initial
`none` probe is rejected. Public key probing matches candidate identities only,
and the candidate result enters the `x/crypto` public key cache through
`Permissions`. Target and session policy checks run after the signature
succeeds, and the connection success event is published after the handshake
completes.

Optional enhancements include OpenSSH certificates, keyboard-interactive
(MFA or approval), OIDC-issued short-lived SSH certificates, and enterprise
IdPs.

**Key constraints**

- Successful authentication establishes the user identity. It does not
  establish authorization.
- The SSH username is a target locator, not a login name (see
  [Target selection](#target-selection)). No authenticator derives identity from
  it: static entries and Access credentials derive identity from the matched
  credential entry, certificate and webhook providers from the external
  identity. For Access credentials the locator selects which Access owns the
  credential, which is target selection, not identity.
- Authentication runs only for a username that names an Access. The Access
  lookup happens after the credential is submitted and before credential
  matching, so it does not create a pre-authentication Access oracle.
- Authorization is independent of the SSH username. It receives the
  authenticated identity and the resolved target, and decides whether that
  identity may perform the operation.
- Human identity comes from the authentication result: a webhook or IdP, a
  certificate principal, an OIDC subject, or the `username` on a CRD credential
  entry.
- Passwords are never written to disk in plaintext or recorded in audit.
  Static passwords use strong hashes only.
- Providers run in a fixed order: static public keys, static passwords, Access
  credentials, the external webhook, then anonymous. The first provider that
  recognizes the credential produces the identity; providers return "not
  provided" for credentials they do not handle, and any other error rejects the
  attempt. Anonymous accepts every credential the earlier providers did not, so
  enable it only when that fallback is intended. kube-ssh does not combine
  providers, so multi-factor authentication is not supported.

**Password authentication**: kube-ssh treats the SSH `password` method as token
authentication. The SSH username identifies the target locator only. The
password is an opaque token that participates in credential matching and is not
parsed as a username/password pair. After CRD-local authentication succeeds, the
user identity comes from the matching `spec.credentials[].username`; it is not
inferred from the SSH username or password.

Without an external identity source, a CRD `Access` can declare local user
information on each credential. `spec.credentials[].username` is the local
username produced after that credential succeeds. `uid` and `groups` are
additional identity attributes. One key or password credential entry maps to
one user. If multiple users share the same secret, declare multiple credential
entries, each with its own local username.

`spec.credentials` is optional. When an Access declares none, static, webhook,
or anonymous identities can still target it; those identities use the gateway
default capabilities and the Access container constraints.

CRD token and public key authentication resolve the target `Access` exactly from
the SSH username and then match credentials only within that Access
`spec.credentials`. Different Access resources can reuse the same token or
public key without cross-Access fallback or precedence. Within one Access,
credential usernames must be unique, and the same credential material cannot
map to different identities. These conflicts fail authentication and surface
through Access status.

### Authorization

```text
Authorize(ctx, request) -> decision
```

**Key constraints**

- Authorize each SSH channel independently. Authorizing once when the
  connection is established is insufficient.
- Kubernetes `pods/exec` and `pods/portforward` permissions are `create` on the
  subresource. Checking `get pods` is insufficient.
- kube-ssh does not implement a Kubernetes impersonation execution mode. The
  gateway ServiceAccount makes the actual Kubernetes API requests. Authorization
  chain configuration decides whether SubjectAccessReview additionally checks
  the real user's permissions.
- Port forwarding and dynamic proxying require stricter dedicated policy.
- The authorization chain uses first-decisive-wins semantics: authorizers run
  in configuration order. The first `Allow` or `Deny` decides. `NoOpinion`
  passes to the next authorizer.
- CRDs, static policy, HTTP webhooks, and Kubernetes SAR are peer authorization
  sources. Deployment configuration selects which system has the final
  decision through chain order.
- Authorization results bind the connection ID, operation ID, target, and
  capability type and are not reused across operations.

#### Access container authorization

`namespace.access.container` lets the caller select a container within the Pod
matched by the Access. An Access credential must restrict accessible containers
so selecting a sidecar cannot expand filesystem, Secret, or network access. This
constraint belongs to credential target policy rather than a new SSH
capability:

```yaml
credentials:
  - username: alice
    publicKeys:
      - ssh-ed25519 AAAA...
    containers:
      - app
    capabilities:
      allow:
        - shell
        - exec
        - sftp
```

`spec.containers` defines the regular containers exposed by the Access.
`spec.credentials[].containers` can only narrow that set. An empty or omitted
list inherits the parent policy; it does not deny every container. The final
container must satisfy the global limit, Access policy, and credential
constraint; otherwise the gateway rejects the operation before opening any
backend channel.

The container is passed as a structured authorization resource:

```text
resource=containers, name=app
```

The resolver verifies that the container exists and applies container policy.
The Access authorizer checks the credential container constraint on every SSH
operation. When the target has no container suffix, the container resolved by
the default rule participates in the same checks.

#### Global policy

Gateway policy uses two layers, `policy.defaults` and `policy.limits`:

- `defaults` supplies values when an Access or credential omits the field.
- `limits` is a hard upper bound that no authentication or authorization
  provider can bypass. Exceeding it returns `Deny` immediately. A passing value
  returns `NoOpinion`, so webhooks, Access policy, SAR, and later authorizers
  still decide in first-decisive-wins order.

Built-in defaults use the Kubernetes default container, standard capabilities
except `ssh_extension`, all client environment variables, and all forwarding
expressions. `ssh_extension` requires explicit permission. Built-in limits
allow everything. Container modes are `KubernetesDefault`, `All`, and `None`.
When the container is omitted, resolution uses the regular container named by
the `kubectl.kubernetes.io/default-container` annotation, or
`spec.containers[0]` when the annotation is absent.

Capability policy uses inherited allowlist semantics. Omitting `capabilities`,
setting `capabilities: {}`, omitting `allow`, and setting an empty `allow` all
inherit the global defaults. A non-empty `allow` switches the credential to its
own allowlist. `"*"` represents every capability, including unknown SSH proxy
extensions. `allow` also accepts implementation-defined capability names; the
built-in constants are the current known set, and new capabilities require no
CRD schema change. An empty object does not mean "deny everything".

Agent forwarding is the standard `agent_forward` capability and has no separate
boolean switch. Pod container extensions and External unknown extensions use
`ssh_extension`, which is disabled by default. Pod extensions run through a
container exec, so Kubernetes SAR maps them to `pods/exec`. Local forwarding
uses `allowDestinations`; remote forwarding uses `allowBinds`. Both accept
`host:port` expressions with `*` wildcards.

Current policy sources are local startup configuration, the Access CRD,
Kubernetes SAR, and HTTP webhooks.

### Kubernetes impersonation trade-off

Kubernetes impersonation sends the real user identity on gateway API requests,
so the API Server applies RBAC to the actual `pods/exec` and `pods/portforward`
requests. Kubernetes audit logs then show the impersonated user, and
authorization closely matches a native Kubernetes client.

kube-ssh does not plan to build this mode in. It propagates the real user
identity into every backend request, requires per-user Kubernetes clients and
REST configs, and requires the gateway ServiceAccount to hold impersonate
permission. That complexity enters every exec, portforward, helper injection,
SFTP/SCP, and remote-forward path.

The recommended execution mode is: the gateway ServiceAccount performs the
Kubernetes API requests, and kube-ssh performs SSH authentication, target
resolution, and business authorization. When Kubernetes RBAC is an
authorization source, enable Kubernetes SAR in the chain. When enterprise IAM,
CRD policy, or a webhook decides access, those authorizers can return terminal
`Allow` or `Deny` decisions.

### Target selection

The SSH username locates the Access: `namespace.access`, refined inside that
Access with `~pod` or `.container`. Authentication produces identity only; it
never selects a target. Because the username carries target routing, human
identity must not be inferred from it.

A username that names no Access fails authentication. The Access resolver then
selects the Pod or external endpoint from the Access configuration.

**Avoid** passing the target in the remote command; that conflicts with
`ssh pod cmd`, `scp`, and `sftp` semantics. Security decisions do not depend on
a hostname supplied by the SSH client; the standard SSH protocol cannot carry a
hostname reliably.

**Multi-backend matching**: Pod Access selects a candidate Pod at random by
default and supports Random, RoundRobin, LeastConnections, Newest, Oldest, and
session affinity. External Access selects from explicit endpoints and supports
Random, RoundRobin, LeastConnections, and session affinity; the endpoint
`weight` is the weight source. Pod-only fields and algorithms do not participate
in External resolution.

Audit records the raw SSH username, the resolved target locator, the
authenticated principal, and the authentication method.

### SSH proxy targets

`type: External` targets a workload that already runs a complete `sshd` and
whose callers need native SSH, PAM, login, and extension semantics. The
upstream may be in a Pod, elsewhere in the cluster, or on any reachable host.
The SSH username still uses the `namespace.access` locator; External targets do
not accept Pod or endpoint suffixes. The resolver selects and binds one endpoint
after authentication. The inbound SSH connection establishes exactly one
upstream SSH connection; it does not dial during authentication callbacks and
does not switch endpoints after failure.

Each endpoint declares `address`, `port`, upstream `username`, and an optional
`weight`. It configures upstream credentials as `privateKeys` or
`privateKeysFrom`, or as `passwords` or `passwordsFrom`. Host key verification
uses `publicKeys` or `publicKeysFrom`, or `insecureSkipVerification`. Private
keys and passwords are tried in configuration order, inline values first and
then referenced values. `address` is a DNS name or IP address and does not
include a port. An in-cluster `sshd` uses its Service DNS name in the same
`address` field; there is no separate `serviceName` branch with different
semantics. The selected endpoint enters the `target_resolution.result`,
operation, and connection audit events as `target.endpoint`; credentials,
candidate lists, and random-selection state are not recorded.

The gateway configures upstream authentication material explicitly on the
endpoint: inline private keys, Secret-referenced private keys, or inline or
Secret-referenced passwords. Inline private keys and passwords are gateway
configuration inside Access, not inbound user credentials. Inbound passwords
and public keys only establish user identity. The gateway never forwards them,
reuses them, or uses them as a fallback when upstream credentials are missing.
An upstream authentication failure closes the connection.

Upstream host keys are pinned through the endpoint's OpenSSH public keys;
multiple keys support rotation. Only explicit `insecureSkipVerification` skips
verification, and that setting is mutually exclusive with pinned keys.

The SSH connector owns a narrow endpoint dial boundary. `address` accepts only
a DNS name or IP address; the port comes from a separate field. URL schemes,
paths, userinfo, queries, fragments, and embedded ports are rejected when the
connection is created. The connector binds the TCP and SSH handshake to the one
`address:port` selected during resolution. Downstream SSH channels and requests
cannot supply or rewrite the upstream dial target. The Access API does not
resolve Kubernetes Services; cluster NetworkPolicy owns outer network
reachability.

The proxy preserves the type, payload, want-reply, reply, ordinary data, and
extended data of each SSH channel and request. Known protocols map to existing
`shell`, `exec`, `sftp`, `scp`, `local_forward`, `remote_forward`, and
`agent_forward` capabilities and are authorized before any upstream side
effect. Unknown channels and requests pass through only when `ssh_extension` is
explicitly allowed. The built-in default capability list excludes
`ssh_extension`; `allow: ["*"]` explicitly allows every capability, including
extensions. Extension payloads and environment values never enter audit.

External `Ready=True` means only that an endpoint is declared. The controller
does not resolve upstream Secrets, keys, or addresses in advance and does not
run DNS, TCP, or SSH probes. At connection time the gateway resolves the
selected endpoint's credentials and host key; failure rejects the connection.
Established connections keep the endpoint and Secret snapshot from connection
time; updates affect new connections only.

### Access endpoints

`Access.status.endpoints` publishes SSH connection targets to callers. Each item
contains the username that locates the Access and an address with a port. The
address can be a concrete `host:port` or the platform node address template
`{NodeIP}:port`. The template describes "use a node address that the cluster
allows publishing" and does not identify a specific node.

Explicitly configured advertise addresses are the authoritative gateway address
input. When addresses are not configured and the Helm adapter exposes the
gateway as a NodePort Service with a fixed nodePort, the adapter generates
`{NodeIP}:port` from that nodePort as the default address. Other Service types
do not implicitly generate node address templates.

kube-ssh publishes addresses or templates but does not read node metadata and
does not resolve `{NodeIP}`. An installer consuming Access status resolves the
template to concrete endpoints according to the cloud's node Host/IP
declaration protocol. Callers that do not use an installer can display the
template as a readable connection target pending cluster address resolution.

## Extension points and configuration

### Extension points

The gateway decision flow uses the following independently replaceable
interfaces:

| Extension point | Responsibility |
| --- | --- |
| `SSHAuthenticator` | Verify SSH password or public key credentials and produce a stable principal and authentication attributes |
| `target.Resolver` | Resolve the Access named by the SSH username and the authenticated identity into a bound Pod/container or External Access/endpoint |
| `authz.Authorizer` | Decide whether the principal may perform a specific SSH operation against the target |
| `audit.Sink` | Receive structured audit events; the current implementation writes stdout JSON |

### Configuration sources

The same extension points support multiple implementations, ordered from least
to most deployment complexity.

**Local CLI or environment configuration** (development and small deployments)

Declare identity credentials and authorization rules in gateway startup
configuration. Targets still come from Access, so this source does not remove
the Kubernetes dependency.

**Kubernetes CRD** (Kubernetes-native installation and GitOps)

The gateway watches `ssh.xiaoshiai.cn/v1, Kind=Access` through an informer and
applies configuration changes without a restart. A Pod Access resolves and
binds a Pod/container and enters Pod SSH. An External Access resolves and binds
an endpoint and enters the SSH proxy protocol passthrough.

**HTTP webhook** (enterprise integration)

The gateway calls an external service at decision points for dynamic logic that
a CRD cannot express:

- enterprise IAM or SSO identity verification
- dynamic authorization
- identity mapping (enterprise identity to kube-ssh user, groups, and audit
  fields)

### HTTP webhook protocol

kube-ssh webhooks use a kube-ssh JSON protocol and do not reuse Kubernetes
`TokenReview` or `SubjectAccessReview` objects. Authentication needs the SSH
username and credential; authorization needs the authenticated identity,
target attributes, SSH capability, and forward host and port. Wrapping native
Kubernetes review objects would lose information or misrepresent it.

The webhook HTTP client uses familiar Kubernetes webhook configuration fields
without requiring a kubeconfig:

- `server`: complete webhook URL.
- `proxyURL`: optional HTTP proxy.
- `token`: optional bearer token.
- `username` / `password`: optional basic authentication.
- `certFile` / `keyFile`: optional mTLS client certificate.
- `caFile`: optional server CA.
- `insecureSkipTLSVerify`: skip TLS verification for tests or controlled
  environments only.
- `timeout`: per-request timeout, default 2 seconds.

`client-go` builds the HTTP/TLS transport and authentication configuration. An
explicit `caFile` trusts only that file's CAs; otherwise the system trust roots
apply. Bearer token and basic authentication are mutually exclusive. `caFile`
and TLS verification skipping are mutually exclusive. The webhook client sends
requests only to the configured endpoint and does not follow redirects, so
authentication credentials or SSH credentials in a request are not handed to
another address.

Authentication webhook request:

```json
{
  "type": "password",
  "sshUser": "default.nginx.app",
  "password": {
    "password": "..."
  }
}
```

Public key authentication request:

```json
{
  "type": "publickey",
  "publicKey": {
    "authorizedKey": "ssh-ed25519 AAAA...",
    "fingerprint": "SHA256:..."
  }
}
```

Authentication webhook response:

```json
{
  "authenticated": true,
  "user": {
    "name": "alice@example.com",
    "groups": ["platform"]
  },
  "method": "webhook"
}
```

`authenticated=false` means the credential was explicitly rejected. A webhook
call failure, an `error` field, or an invalid response shape fails
authentication. An authentication webhook returns identity only; the SSH
username locates the Access that provides the target. Identity is not an
authorization decision; `authz.Authorizer` still runs for every operation.

Authorization webhook request:

```json
{
  "user": {
    "name": "alice@example.com",
    "groups": ["platform"]
  },
  "attributes": {
    "action": "exec",
    "resources": [
      {"resource": "targets", "name": "kube"},
      {"resource": "namespaces", "name": "default"},
      {"resource": "pods", "name": "nginx"},
      {"resource": "containers", "name": "app"}
    ],
    "path": "kube/namespaces/default/pods/nginx/containers/app",
    "extra": {
      "command": ["echo ok"]
    }
  }
}
```

Authorization webhook response:

```json
{
  "decision": "Allow",
  "reason": "ticket approved"
}
```

`decision` can be `Allow`, `Deny`, or `NoOpinion`. The chain uses
first-decisive-wins semantics. `Allow` permits the current SSH operation,
`Deny` rejects it, and `NoOpinion` passes to later authorizers such as CRD
policy or Kubernetes SAR. A webhook call failure, an `error` field, or an
invalid decision fails closed.

### Security constraints

- The gateway locally validates permissions returned by external hooks. A hook
  cannot construct arbitrary Kubernetes API requests.
- Hook calls are bounded by the request timeout. Authentication and
  authorization hook failures fail closed.
- An external authorization system can return terminal `Allow` or `Deny`
  decisions, but it affects only kube-ssh operation decisions. It cannot
  construct or expand the gateway's actual Kubernetes API permissions.
- Every decision result binds the connection ID, operation ID, user, and
  capability type. Private keys, tokens, passwords, and Secret values are never
  recorded.

## Audit

Audit uses a versioned JSON envelope with stable correlation identifiers:

- `connection_id`: UUIDv7 generated for each TCP/SSH connection.
- `operation_id`: UUIDv7 generated for each shell, exec, SFTP, SCP, port
  forwarding, or agent forwarding operation.

Stable event types are `connection.start`, `authentication.result`,
`target_resolution.result`, `connection.ready`, `connection.end`,
`operation.start`, and `operation.end`. `operation.end` records the final
authorization decision, reason, result, duration, exit code, and error. Denied
and failed operations still close their start and end lifecycle.

Identity context includes the raw SSH username, principal ID, name, email, and
groups, authentication method, public key fingerprint, and target namespace,
Pod, and container. Passwords, tokens, public or private key material, Secret
values, environment values, and arbitrary authentication Extra fields are never
recorded. Container extension payloads, reply payloads, environment values, and
X11 cookies also stay out of audit. Extension operations record only the
channel, request, or subsystem entry, authorization decision, exit code, and
byte counts.

Audit writes go through the `Sink` interface. The default sink writes stdout
JSON. A bounded asynchronous queue drops new events when full without blocking
SSH requests, and low-cardinality Prometheus metrics report delivery results.
Shutdown stops accepting connections first and drains the queue within the
configured timeout.

## Deployment and high availability

- **Deployment shape**: run as a Kubernetes Deployment and expose the SSH port
  through a LoadBalancer Service. Multi-tenant or multi-cluster entry points can
  split Deployments and host keys as needed.
- **Optional node data plane**: run one hostNetwork `kube-ssh-node` DaemonSet per
  Linux node and mount the local CRI Unix socket. The gateway connects to the
  node component directly through the node HostIP and TLS, authenticating with
  OIDC or Ed25519 signatures.
- **Host key sharing**: gateway replicas mount the host key from the same file
  source so one DNS entry point keeps a stable key. Kubernetes can implement
  this with a Secret mount; the deployment system owns rotation.
- **Stateless design**: the gateway keeps no persistent state; sessions live in
  process goroutines. A rolling update terminates in-flight sessions with the
  old Pod, and clients reconnect.
- **Graceful drain**: configure a `preStop` hook with a wait period. The gateway
  rejects new connections during drain and exits after existing sessions finish.
  Sessions that exceed the wait period are disconnected.
- **Concurrent session limit**: configure a maximum concurrent session count per
  instance to prevent memory exhaustion. Scale horizontally with HPA using
  active sessions or connection count.
- **Long connections and timeouts**: Kubernetes exec and portforward are subject
  to API Server, kubelet, and load balancer timeouts. Configure SSH keepalives
  and record disconnect reasons for audit.

## Observability

**Prometheus metrics**

| Metric | Type | Description |
| --- | --- | --- |
| `kube_ssh_active_connections` | Gauge | Current active SSH connections |
| `kube_ssh_active_operations` | Gauge | Current active operations by kind and capability |
| `kube_ssh_auth_attempts_total` | Counter | Authentication attempts by credential and result |
| `kube_ssh_operations_total` | Counter | SSH operation results by kind, capability, and result |
| `kube_ssh_operation_duration_seconds` | Histogram | SSH operation duration |
| `kube_ssh_stream_bytes_total` | Counter | Bytes copied through forwarded streams |
| `kube_ssh_backend_operation_duration_seconds` | Histogram | Pod backend operation duration |
| `kube_ssh_audit_events_total` | Counter | Audit delivery results |

Extension streams use `kind="ssh_extension"` for open, close, and byte counts;
operations use `capability="ssh_extension"`.

**Structured log fields (JSON)**

```json
{
  "time": "...",
  "level": "info",
  "connection_id": "...",
  "operation_id": "...",
  "user": "alice@example.com",
  "auth_method": "publickey",
  "source_ip": "...",
  "target_namespace": "default",
  "target_pod": "nginx-xxx",
  "target_container": "app",
  "capability": "shell",
  "command": "...",
  "exit_code": 0
}
```

## Project structure

Command entry points live in `cmd/`. Product code lives under `pkg/` so design
documents, deployment scripts, and example configuration stay out of the
repository root. Kubernetes API types live in `apis/`, generated code in
`pkg/generated/`, deployment assets in `deploy/`, and code-generation scripts in
`hack/`.

Go `internal/` directories are prohibited. `pkg/` is the repository code archive
layer. Packages are organized by semantic layer:

| Package | Ownership |
| --- | --- |
| `gateway` | Process configuration and dependency assembly; inbound SSH authentication, target resolution, protocol selection, operation authorization, audit, and connection lifecycle |
| `authn` / `authz` / `audit` | Independent interfaces and adapters for credential authentication, operation authorization, and audit records |
| `target` | Resolved targets, typed bindings, and resolver inputs |
| `sshprotocol` | Protocol interfaces and shared operation lifecycle for one authenticated SSH connection |
| `podssh` / `sshproxy` | The two complete connection protocol adapters; the former terminates the protocol and executes Pod operations, the latter proxies a complete upstream SSH connection |
| `extension` | Gateway-side extension manager, extension root resolution, and security guardrails |
| `extension-protocol` | Stream-mode negotiation, bounded prefixes, and stdio/yamux adapters shared with external entries |
| `backend` | Execution seam for Pod and Node commands, port forwarding, and helper operations; each transport hides its concrete path |
| `backend/apiserver` | Executes Pod operations through Kubernetes API Server `pods/exec` and `pods/portforward` and owns gateway-side helper injection |
| `backend/cri` | Executes Pod operations through the node-local CRI data plane via `pkg/node/client` |
| `backend/nodehost` | Executes Node host-namespace operations through `kube-ssh-node` via `pkg/node/client` |
| `backend/helper` | Target helper commands, manifest verification, and external process hosting |
| `node` | Standalone `kube-ssh-node` daemon (`cri-streaming` SPDY, `coreos/go-oidc/v3` or Ed25519 auth, CRI v1 and host `nsenter` execution); `node/client`, `node/target`, and `node/access` are gateway-facing subpackages |
| `podtarget` | Kubernetes Pod target representation, resolution, container selection, and Pod instance binding |
| `accesspolicy` | Access CRD authentication, target and endpoint selection, authorization, status, and informer runtime |
| `ioproxy` | Bidirectional stream copy, half-close, context shutdown, terminal result, and traffic observation |
| `wildcard` | Policy-neutral `*` wildcard matching |
| `webhook` / `metrics` / `version` | HTTP webhook transport, observability records, and build version information |

Dependencies point from the gateway composition layer to these interfaces and
adapters. `target` does not depend on authentication implementations, and
authentication produces identity only. `podssh` depends
only on `backend` interfaces. `sshproxy` owns the upstream SSH connector.
Each connection protocol adapter stays independent of concrete `gateway` types.
`backend` is an independent top-level execution package shared across Pod and
Node targets. The backend and its transports do not depend on the `podssh` SSH
protocol implementation. SSH Proxy connects to an endpoint that already runs
`sshd`; Pod or cluster location does not change this responsibility.

Stream adapters must distinguish write-side EOF from a complete close. After a
half-close, the opposite direction can still drain. A complete close must
unblock all blocking I/O owned by the adapter. The helper takes ownership of the
closeable stdio it receives. When the connection closes or the context is
cancelled, the connection owner closes the underlying transport and then waits
for stream work to exit. A yamux FIN closes only the write side; it does not
replace a complete close or cancellation.

Invalid target parameters, policy rejection, unavailable targets, and connection
binding conflicts use the standard error types from
`k8s.io/apimachinery/pkg/api/errors`. Errors returned by dependencies preserve
their original chain, and added operation context uses `%w` so Kubernetes
status, cancellation, and underlying errors remain identifiable. SSH adapters
map errors to protocol failures and never send HTTP status codes to clients.

The Pod data plane execution path is fixed:

```text
podssh -> backend.Backend
             |-- API Server
             `-- CRI -> kube-ssh-node -> CRI v1
```

`backend` is the sole semantic owner of the helper, SFTP/SCP,
non-loopback dialing, remote forwarding, and agent forwarding. The transport
adapters only execute commands, perform port forwarding, and prepare the helper
on their own path; they do not duplicate SSH operation semantics. Compile-time
dependencies point at the seam: the `apiserver`, `cri`, and `nodehost` adapters
implement `backend.Backend`, and `gateway`, as the composition root, selects
and injects them.

Current top-level directories:

```text
cmd/
  kube-ssh/
  kube-ssh-helper/
  kube-ssh-node/
apis/
  ssh/v1/
extension-protocol/
pkg/
  gateway/
  authn/
  authz/
  audit/
  accesspolicy/
  target/
  podtarget/
  sshprotocol/
  podssh/
    backend/
      apiserver/
      cri/
        node/
      helper/
  sshproxy/
  ioproxy/
  wildcard/
  webhook/
  metrics/
  version/
  generated/
    clientset/
    informers/
    listers/
deploy/
test/
  e2e/
  integration/
hack/
examples/
```

## Implementation stack

- **SSH server**: use the upstream `golang.org/x/crypto/ssh` for the handshake and
  protocol. The gateway manages listeners, connection cancellation,
  authentication negotiation, and channel and request dispatch. The Pod adapter
  implements sessions; the SSH proxy adapter forwards the upstream protocol.
  Connection business state uses explicit structs.
- **Kubernetes client**: `client-go`. Exec uses
  `k8s.io/client-go/tools/remotecommand`; port forwarding uses
  `k8s.io/client-go/tools/portforward`.
- **CRD runtime**: generated clientset and listers with `client-go` shared
  informers. Credential matching uses informer indexes; the status controller
  uses a rate-limiting workqueue.
- **Configuration**: command line or environment variables, HTTP authentication
  and authorization webhooks, and workload-local Access CRDs.

## Risks

- Long Kubernetes exec sessions are subject to API Server, kubelet, and load
  balancer timeouts.
- File transfer depends on successful helper injection. The target container
  needs a writable helper directory (default `/tmp`).
- `ssh -D` and non-loopback `ssh -L` expand the access scope. Destination
  authorization, rate limiting, and audit are essential.
- Multi-tenant deployments must prevent constructed usernames, certificate
  principals, or hostnames from bypassing authorization.
- Helper distribution mode and version compatibility affect usability,
  security, and failure diagnosis.
- Unstable host keys cause repeated client security warnings and diverge from
  native SSH behavior.
- Kubernetes exec cannot fully map the SSH `signal` request; non-PTY signal
  behavior is best effort.
- External hooks are on the authentication and authorization critical path; set
  timeouts and fail closed.
- CRDs, webhooks, static policy, and Kubernetes SAR can all be authorization
  decision sources. When Kubernetes RBAC must be the backstop, enable SAR
  explicitly and order the chain to produce the intended final decision.
