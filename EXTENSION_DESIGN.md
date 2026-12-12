# kube-ssh Container Extension Design

## Contents

- [1. Scope and goals](#1-scope-and-goals)
- [2. Architecture](#2-architecture)
- [3. Extension layout and routing](#3-extension-layout-and-routing)
- [4. Authorization and audit](#4-authorization-and-audit)
- [5. Wire protocol](#5-wire-protocol)
- [6. Helper hosting contract](#6-helper-hosting-contract)
- [7. End-to-end examples](#7-end-to-end-examples)
- [8. Security guardrails and invariants](#8-security-guardrails-and-invariants)
- [9. Failure semantics](#9-failure-semantics)
- [10. Acceptance scenarios](#10-acceptance-scenarios)
- [11. Design trade-offs](#11-design-trade-offs)

## 1. Scope and goals

This document defines the single container extension mechanism for `kube-ssh`
Pod targets. X11 (a Go extension compatible with standard RFC 4254 `ssh -X`)
and Wayland (the Rust `kube-ssh-desktop-agent`) are the reference end-to-end
use cases.

Core principles:

- **One extension model, one shape.** Every container-side extension is an
  executable under the target container's configured extension roots. It can
  be written in any language (Go, Rust, C++, and so on) and speaks one
  bidirectional multiplexed protocol based on `yamux`.
- **The gateway is a tunnel and security guardrail.** The `kube-ssh` gateway
  and `kube-ssh-helper` contain no X11, Wayland, or other extension business
  logic. They own authentication, target resolution, `ssh_extension`
  authorization, audit, security guardrails, and the generic mapping between
  SSH primitives and `yamux`.
- **One capability.** There is no separate extension capability beyond
  `ssh_extension`. Pod SSH and External Access authorize all non-built-in SSH
  extensions through `ssh_extension`. Pod targets map to `pods/exec` (`create`)
  in Kubernetes SubjectAccessReview.
- **Standard protocol compatibility.** Standard OpenSSH `ssh -X` clients and
  the `kube-ssh-desktop` X11 mode both use RFC 4254 `x11-req` and a
  server-initiated `x11` channel. A container `x11` extension handles them
  end to end; kube-ssh defines no non-standard X11 tunnel protocol.

### 1.1 Goals

- Support container extensions written in any language (for example a Go `x11`
  extension or the Rust Wayland agent). Extensions can process session
  requests, subsystems, and channels, inject restricted environment variables,
  and ask the gateway to open SSH channels toward the client.
- Use fixed extension roots in the target container. Deployment can populate
  them from an `initContainer` into `emptyDir` or `tmpfs` (mounted
  `readOnly: true` in the target) or bake them into the image.
- Let `kube-ssh-helper` own process discovery, process-group creation (PGID),
  and `PR_SET_PDEATHSIG` on the direct child. When the SSH connection ends, the
  helper reclaims the process group with `-pgid`. When one subsystem ends, the
  extension observes EOF and cleans up that session's runtime itself.

### 1.2 Non-goals

- No separate extension capability or dynamic capability registry.
- No in-process extension interface or Go `.so` loading in the gateway, and no
  out-of-process gRPC extension process on the gateway side.
- No change to the implementation or authorization ownership of built-in
  capabilities (`shell`, `exec`, `scp`, `sftp`, `direct-tcpip`,
  `tcpip-forward`, and `agent_forward`).
- The SSH client cannot specify an arbitrary container binary path or command
  line. Routing is limited to controlled entries under the extension roots.
- No change to the transparent upstream passthrough model of External Access
  (`sshproxy`).
- Unknown global requests are not routed to extensions on the Pod path.
  `keepalive@openssh.com` and `no-more-sessions@openssh.com` are answered by the
  core; other global requests remain rejected.

### 1.3 Terminology

| Term | Meaning |
| --- | --- |
| Extension | A container-side executable that handles one SSH entry through the extension protocol. Written as "container extension" when the container location matters. |
| Extension root | One configured directory that contains the `requests`, `subsystems`, and `channels` entry directories. |
| Extension entry | One `(kind, name)` pair resolved under an extension root, for example `requests/x11-req`. |
| Extension process | The OS process started by `kube-ssh-helper exec-extension` for one extension entry. |
| Gateway | The `kube-ssh` process that terminates inbound SSH, resolves targets, authorizes operations, records audit, and relays extension streams. |
| Helper | The `kube-ssh-helper` binary injected into the target container to host extensions and provide helper capabilities. |

## 2. Architecture

```text
SSH client (native ssh -X / kube-ssh-desktop / other standard or extended clients)
  |  standard SSH (unknown request / subsystem / channel + server-initiated channel)
  v
kube-ssh gateway (core: authentication / target resolution / ssh_extension
                  authorization and audit / security guardrails)
  |-- External Access: sshproxy + ssh_extension upstream passthrough
  \-- Pod SSH (podssh):
        |-- built-in core: shell / exec / sftp / scp / direct-tcpip /
        |                   tcpip-forward / agent
        \-- generic extension relay: every non-built-in request / subsystem /
                          channel is multiplexed over yamux control and data
                          streams to the container extension process
  |
  | (API Server pods/exec or CRI v1 streaming carrying one yamux session)
  v
container kube-ssh-helper exec-extension (root resolution + PGID/Pdeathsig)
  v
configured extension roots (default /run/kube-ssh/extensions,
                               /usr/libexec/kube-ssh/extensions)
  |-- requests/x11-req                 -> ../bin/x11      (standalone Go binary)
  |-- subsystems/wayland@xiaoshiai.cn  -> ../bin/wayland  (standalone Rust binary)
  \-- channels/<custom-channel>        -> ../bin/<custom> (any language)
```

## 3. Extension layout and routing

### 3.1 Extension roots

The container searches two controlled extension roots in priority order. The
gateway may override the roots through its configuration; client input and
container environment variables never select them.

1. `/run/kube-ssh/extensions` — recommended for an `initContainer` that writes an
   `emptyDir` or `tmpfs` volume mounted `readOnly: true` into the target.
2. `/usr/libexec/kube-ssh/extensions` — for image-baked extensions that need the
   image's dynamic libraries and runtime, such as a Rust Wayland agent matched
   to GNOME, PipeWire, and GStreamer versions.

Each root has three fixed subdirectories keyed by SSH entry type. The file name
is the SSH protocol name and may be a relative symlink to `bin/<name>` in the
same root:

```text
/run/kube-ssh/extensions/
  |-- bin/
  |     |-- x11
  |     \-- wayland
  |-- requests/
  |     \-- x11-req                     -> ../bin/x11
  |-- subsystems/
  |     \-- wayland@xiaoshiai.cn        -> ../bin/wayland
  \-- channels/
        \-- <custom-channel-type>       -> ../bin/<custom>
```

- **Per-connection process reuse.** Within one SSH connection, each
  `(kind, name)` entry starts one extension process and reuses its `yamux`
  session until the connection closes. Different entries own separate processes
  even when they symlink to the same executable. Closing one session or
  subsystem ends only the corresponding logical session or data stream and
  never terminates a reused extension process early. Extensions should observe
  `ext.session_closed` or the relevant `ext.stream` EOF and release per-session
  resources.
- **Writable state directory.** Extensions that need temporary files, such as
  X11 Xauthority, prefer `XDG_RUNTIME_DIR` and otherwise use the container
  temporary directory. The extension creates the directory with mode `0700`
  and credential files with mode `0600`.
- **Typical `initContainer` plus `tmpfs` deployment**:

```yaml
volumes:
  - name: kube-ssh-extensions
    emptyDir:
      medium: Memory
initContainers:
  - name: install-extensions
    image: registry.example.com/kube-ssh-extensions:v1
    command: ["cp", "-a", "/extensions/.", "/run/kube-ssh/extensions/"]
    volumeMounts:
      - name: kube-ssh-extensions
        mountPath: /run/kube-ssh/extensions
containers:
  - name: app
    volumeMounts:
      - name: kube-ssh-extensions
        mountPath: /run/kube-ssh/extensions
        readOnly: true
```

### 3.2 Name and path validation

- An entry name matches `^[a-z0-9][a-z0-9._@-]{0,127}$`. `/`, `..`, and empty
  names are invalid.
- After resolving symlinks, the final executable must be a regular executable
  file strictly inside its extension root. A path that escapes the root is
  rejected.
- Built-in reserved entries (`shell`, `exec`, `pty-req`, `window-change`, `env`,
  `sftp`, `auth-agent-req@openssh.com`, `tcpip-forward`,
  `cancel-tcpip-forward`, `session`, `direct-tcpip`, and similar) are always
  intercepted by the core. Extensions cannot hijack built-in capabilities.

## 4. Authorization and audit

### 4.1 `ssh_extension` authorization paths

All Pod non-built-in SSH extensions use `authz.CapabilitySSHExtension`
(`"ssh_extension"`) and `gateway.connectionExtensionOperationSpec`:

| Trigger | `Attributes.Path` | `Attributes.Extra` |
| --- | --- | --- |
| Non-built-in session request (for example `x11-req`) | `<target>/channels/<ch>/requests/<req>` | `channel_type`, `request_type` |
| Non-built-in session subsystem (for example `wayland@xiaoshiai.cn`) | `<target>/channels/session/requests/subsystem/subsystems/<name>` | `channel_type="session"`, `request_type="subsystem"`, `subsystem` |
| Non-built-in inbound SSH channel | `<target>/channels/<ch>` | `channel_type` |
| Extension-initiated `open_channel` (for example `x11`) | `<target>/outbound-channels/<ch>` | `direction="outbound"`, `channel_type` |

### 4.2 Authorization and Kubernetes SAR mapping

- `ssh_extension` is disabled by default and must be enabled explicitly in
  policy or an `Access`. External webhooks and fine-grained policy authorize
  individual entries through `Attributes.Path` and `Attributes.Extra` using
  `request_type`, `subsystem`, `channel_type`, and `direction`.
- The built-in `Access` capability policy operates on capability names and does
  not inspect extension entries. To restrict `ssh_extension` to specific
  entries, use an authorization webhook with `Attributes.Path`, or split the
  policy across `Access` resources.
- `x11-req` and the later extension-initiated `x11` outbound channel are two
  independent authorization decisions. A policy that limits X11 by entry must
  allow both `<target>/channels/session/requests/x11-req` and
  `<target>/outbound-channels/x11`.
- **Kubernetes SAR mapping.** Pod extensions start through a container exec, so
  `KubernetesSARAuthorizer` maps `CapabilitySSHExtension` with `targets="kube"`
  directly to `pods/exec` (`create`) on the target Pod. External targets keep
  returning `DecisionNoOpinion` because `targets != "kube"`.

### 4.3 Audit and credential hygiene

- The gateway records `operation.start` and `operation.end` from facts it owns:
  user identity, target resources, `name="ssh_extension"`,
  `capability="ssh_extension"`, entry metadata (`channel_type`, `request_type`,
  `subsystem`, `direction`), authorization decision, exit code, duration, and
  bidirectional byte metrics.
- The first protocol version accepts no free-form audit fields from extensions.
  Extension payloads, credentials, X11 cookies, and bootstrap tickets never
  enter logs, audit, or metrics. This removes the risk of an extension writing
  secrets into the audit stream.

## 5. Wire protocol

The gateway and any language extension use one cross-language protocol: a
single `yamux` session over the controlled `stdin` and `stdout` provided by
`kube-ssh-helper`. The gateway is the `yamux` client; the container extension is
the `yamux` server. Go implementations use `hashicorp/yamux`; Rust
implementations use the `yamux` crate.

### 5.1 Stream layout

- **Stream #0 (bidirectional control stream).** The first `yamux` stream the
  gateway opens carries JSON control messages with a 4-byte big-endian length
  prefix (maximum 1 MiB) and an `id` that correlates requests with replies.
  After accepting the control stream, the extension sends `ext.hello`
  (`type="ext.hello"`, `protocolVersion="v1"`) first. The gateway sends no other
  control messages until the version matches. A version mismatch or a
  disconnect before the handshake counts as an extension start failure.
- **Stream #1..N (bidirectional data streams).** Each data stream starts with one
  JSON header frame with a 4-byte big-endian length prefix. After the peer's
  single JSON acknowledgement, the stream switches to a zero-framing raw byte
  stream in both directions. Half-close follows TCP and SSH semantics.

### 5.2 SSH primitives

All primitives express RFC 4254 concepts only. They carry no X11, Wayland, or
other business fields.

#### 1. `ext.request` (gateway to extension, control stream)

Forwards a non-built-in SSH session request from the client.

Request:

```json
{
  "id": 1,
  "type": "ext.request",
  "scope": "session",
  "sessionId": "s-1",
  "requestType": "x11-req",
  "wantReply": true,
  "payload": "<base64 raw RFC 4254 payload>"
}
```

Response:

```json
{
  "id": 1,
  "type": "ext.request_reply",
  "accepted": true,
  "replyPayload": "<base64 optional>",
  "envOverrides": {
    "DISPLAY": "127.0.0.1:10.0",
    "XAUTHORITY": "/tmp/kube-ssh-x11-xxx/Xauthority"
  }
}
```

- When `scope == "session"` and `accepted == true`, the gateway stores the
  guardrail-validated `envOverrides` for that `sessionId` and applies them to a
  later `shell` or `exec` in the session, after filtering the client's `env`
  requests.
- On `accepted == false`, the gateway replies to the client with
  `request.Reply(false, nil)`. Other operations in the session remain available.

#### 2. `ext.session_closed` (gateway to extension, control stream, one-way)

When an SSH session that called `ext.request` ends, the gateway sends:

```json
{
  "type": "ext.session_closed",
  "sessionId": "s-1"
}
```

Extensions use this notification to implement the two-stage session and
connection lifecycle. For example, the X11 extension stops accepting new
connections and removes the temporary `Xauthority` while keeping open `x11`
data streams until the SSH connection closes.

#### 3. `ext.stream` (gateway to extension, new data stream)

Forwards a non-built-in SSH subsystem or custom inbound channel.

The gateway opens a new `yamux` stream and sends a header:

```json
{
  "kind": "subsystem",
  "name": "wayland@xiaoshiai.cn",
  "sessionId": "s-2",
  "extraData": "<base64 optional for a custom channel>"
}
```

After the extension confirms that the entry is ready with `{"ok": true}`, the
gateway replies to the SSH client with `request.Reply(true, nil)` (RFC 4254
§6.5) or accepts the inbound channel. Both sides then pass raw bytes. If entry
resolution, process start, or the first-frame handshake fails (for example
`{"ok": false}`), the gateway replies with `request.Reply(false, nil)` or
rejects the channel. It does not disguise the failure as a non-zero
`exit-status`.

After a successfully started subsystem finishes, the extension closes the
stream and reports `{"type":"ext.stream_exit","sessionId":"s-2","exitCode":0}`
on the control stream. The gateway maps that to SSH `exit-status`
(RFC 4254 §6.10).

#### 4. `ext.open_channel` (extension to gateway, new data stream)

The extension asks the gateway to open a new SSH channel toward the SSH client.

The extension opens a new `yamux` stream and sends a header:

```json
{
  "kind": "open_channel",
  "channelType": "x11",
  "extraData": "<base64 raw RFC 4254 channel extra data>"
}
```

The gateway validates security guardrails and concurrency limits, then calls
`conn.OpenChannel(channelType, extraData)`:

- If the client accepts, the gateway replies `{"ok": true}` on that `yamux`
  stream, passes raw bytes in both directions, and records stream metrics
  (`stream_kind="ssh_extension"`).
- If a guardrail or the client rejects, the gateway replies
  `{"ok": false, "error": "..."}` and closes the stream.

## 6. Helper hosting contract

`kube-ssh-helper` provides one generic hosting subcommand and advertises
`exec-extension` in `Manifest.Capabilities`:

```text
kube-ssh-helper exec-extension --kind <requests|subsystems|channels> --name <entry> \
  [--extension-root <root> ...] [--grace-period 5s]
```

Its responsibility is limited to process hosting inside the container:

1. Resolve and validate the executable under the gateway-provided
   `--extension-root` roots, using the defaults when no root is passed.
2. Start the extension main process in its own process group
   (`Setpgid: true`) and set `PR_SET_PDEATHSIG` (`SIGKILL`) on that direct child
   on Linux. The child inherits the target container's UID, cgroup, namespaces,
   filesystem, and environment (including GPU and device-plugin variables). The
   helper does not raise privileges and does not allocate a PTY.
3. Pass through the extension's `stdin` and `stdout` (yamux) 1:1 and its
   `stderr` for diagnostics only.
4. When `stdin` reaches EOF, the external exec stream closes, or the helper
   receives a stop signal, send `SIGTERM` to the process group
   (`kill(-pgid, SIGTERM)`), wait for `--grace-period` (default 5s), and then send
   `kill(-pgid, SIGKILL)` to reclaim surviving processes in the group.

**Process cleanup boundaries**

- `kill(-pgid, sig)` reaches only processes that remain in the same process
  group. The extension and its helper processes must not call `setsid()` or
  `setpgid()` to leave the inherited group. An extension that does so owns its
  own cleanup before exit.
- `PR_SET_PDEATHSIG` applies only to the direct child that set the flag (the
  extension main process). Grandchildren do not inherit it. It provides a fast
  notification fallback when `kube-ssh-helper` exits unexpectedly.

## 7. End-to-end examples

### 7.1 X11 extension

A standalone static binary lives at
`/run/kube-ssh/extensions/bin/x11`, with
`/run/kube-ssh/extensions/requests/x11-req -> ../bin/x11`.

1. A client (native `ssh -X` or `kube-ssh-desktop`) opens `session #1` and sends
   a standard RFC 4254 `x11-req`.
2. The `kube-ssh` gateway recognizes a non-built-in request, authorizes
   `ssh_extension` (`request_type=x11-req`), and starts the `x11` process
   through `kube-ssh-helper exec-extension --kind requests --name x11-req`,
   establishing a `yamux` session.
3. The gateway sends `ext.request` on the control stream with the raw `x11-req`
   payload.
4. The `x11` extension decodes the protocol name, hexadecimal cookie, and
   screen. It listens on container loopback `127.0.0.1:6010-6063`, writes a
   `0600` `Xauthority` in a `0700` temporary directory, and replies
   `accepted=true` with
   `envOverrides={"DISPLAY":"127.0.0.1:10.0","XAUTHORITY":"..."}`.
5. The gateway reports success to the client. When the client later sends
   `shell` or `exec`, the gateway applies `DISPLAY` and `XAUTHORITY` after
   filtering the client environment.
6. A container X11 application connects to `127.0.0.1:6010`. The extension opens
   a new `yamux` stream with
   `ext.open_channel("x11", marshal(originHost, originPort))`. After guardrail
   validation the gateway calls `conn.OpenChannel("x11", extraData)` and passes
   the raw X11 bytes in both directions.
7. `session #1` closes. The gateway sends `ext.session_closed("s-1")`. The `x11`
   extension stops its listener and removes the temporary `Xauthority`; open
   `x11` streams continue.
8. The SSH connection closes. The gateway closes the `yamux` session and exec
   stream, and `kube-ssh-helper` sends `SIGTERM` and then `SIGKILL` to the
   process group (`-pgid`). The gateway writes `operation.end` audit.

### 7.2 Wayland extension

The target desktop container provides the Rust `kube-ssh-desktop-agent` at
`/run/kube-ssh/extensions/bin/wayland` (or under
`/usr/libexec/kube-ssh/extensions/bin/wayland`) and links
`subsystems/wayland@xiaoshiai.cn -> ../bin/wayland`.

1. `kube-ssh-desktop-gateway` connects to `kube-ssh`, opens an SSH session, and
   requests subsystem `wayland@xiaoshiai.cn`.
2. The `kube-ssh` gateway recognizes a non-built-in subsystem, authorizes
   `ssh_extension` (`subsystem=wayland@xiaoshiai.cn`), and starts the Rust
   extension through `kube-ssh-helper exec-extension`, establishing a `yamux`
   session.
3. The gateway opens a `yamux` data stream with
   `ext.stream(kind="subsystem", name="wayland@xiaoshiai.cn")`. After
   `{"ok": true}` it replies to the client with `request.Reply(true, nil)` and
   passes raw bytes.
4. `kube-ssh-desktop-gateway` and the Rust extension exchange a one-time
   bootstrap ticket, the gateway private QUIC address, and display parameters
   on this controlled stream. The Rust extension starts `dbus-daemon`,
   PipeWire, and `gnome-shell --wayland --headless` and opens an outbound
   private QUIC media tunnel. Audio, video, keyboard, and pointer traffic do not
   pass through SSH TCP or the Kubernetes API Server. A future auxiliary
   control channel toward the SSH client reuses the same `ext.open_channel`
   primitive.
5. Cleanup has two layers:
   - **Subsystem close with the SSH connection intact**: the gateway closes the
     `yamux` `ext.stream` and ends that operation's audit. The reused extension
     process stays alive. The Rust agent observes `ext.stream` EOF and stops
     its desktop runtime (`gnome-shell`, PipeWire, `dbus-daemon`, and
     `XDG_RUNTIME_DIR`).
   - **Full SSH connection close**: the gateway closes the `yamux` session and
     exec stream. `kube-ssh-helper` sends `SIGTERM` and then `SIGKILL` to the
     process group (`-pgid`) as a fallback for the agent and its group.

## 8. Security guardrails and invariants

Container extensions can request `envOverrides` and `ext.open_channel`. The
gateway and `kube-ssh-helper` enforce these non-bypassable guardrails:

1. **Read-only extension roots.** Recommended deployment installs extension
   binaries with an `initContainer` into `emptyDir` or `tmpfs` and mounts them
   `readOnly: true` in the target, preventing workload processes from replacing
   the extension binary.
2. **Authorization before effect.** Every non-built-in request, subsystem, and
   inbound channel passes `ssh_extension` authorization before the container
   extension starts. Extension-initiated `ext.open_channel` requests are also
   subject to gateway validation and authorization.
3. **Strict `envOverrides` rules.**
   - The gateway denies an extension override of high-risk and core variables:
     `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PATH`, `HOME`, `SHELL`,
     `USER`, `IFS`, `SSH_AUTH_SOCK`, and `KUBERNETES_*`.
   - The gateway `extension.envOverrides` configuration restricts names an
     extension may inject. The default is `DISPLAY` and `XAUTHORITY`; operators
     can extend the allowlist per access method.
   - Keys and values are validated strictly: no empty keys, no `=` in keys, no
     NUL bytes, and a bounded value length.
4. **Strict `ext.open_channel` rules.**
   - Extensions cannot open reserved channel types (`session`, `direct-tcpip`,
     `forwarded-tcpip`, `auth-agent@openssh.com`).
   - Each SSH connection bounds active extension-initiated streams (default 64,
     configurable). Excess requests are rejected and recorded in warnings and
     metrics.
   - Each extension process binds to exactly one authenticated SSH connection
     and cannot reach other users or connections.
5. **Credential hygiene.** Extension payloads, `replyPayload`, and data stream
   bytes never enter logs, audit, or metrics. The first protocol version accepts
   no free-form extension audit fields; the gateway generates audit content from
   its own controlled metadata.
6. **Process cleanup fallback.** `kube-ssh-helper exec-extension` starts the
   extension main process in its own PGID and sets `Pdeathsig` on the direct
   child. Connection closure sends `SIGTERM` and then `SIGKILL` to the group.
   Extensions must release their own children on single-stream EOF and must not
   leave the inherited process group.

## 9. Failure semantics

| Event | Observable result | System behavior |
| --- | --- | --- |
| `ssh_extension` not allowed by policy | SSH request, subsystem, or channel rejected | `operation.end` records `denied`; no container process starts |
| Invalid entry name or symlink escape from an extension root | Request rejected | Validation rejects without executing a file |
| Missing extension or pre-start handshake failure | Request or subsystem returns SSH request failure (`Reply(false)`, RFC 4254 §6.5); inbound channel rejected | Record failure audit; do not send `exit-status` |
| A started subsystem extension exits abnormally | Non-zero SSH `exit-status` (RFC 4254 §6.10) | Close the corresponding `ext.stream` and record failure audit |
| Extension returns forbidden `envOverrides` or an invalid `open_channel` | That operation is rejected (`accepted=false` or `ok=false`) | Record a security warning; keep other channels working |
| Extension process crash or yamux disconnect | Active streams close; started subsystems return non-zero `exit-status` | Clean up extension state for the connection and record failure audit |
| SSH connection closes | Channels close | Gateway closes the exec stream; helper sends `SIGTERM` and then `SIGKILL` to the process group (`-pgid`) |

## 10. Acceptance scenarios

1. **No extension business logic in the core.** The `kube-ssh` gateway and
   `kube-ssh-helper` core contain no X11- or Wayland-specific code, capability
   enumerations, or protocol branches. Extension roots, entry routing,
   `ext.hello` version checks, and process-group cleanup are the only generic
   mechanisms.
2. **Native `ssh -X` and `kube-ssh-desktop` X11 compatibility.** With an
   `initContainer` placing a standalone `x11` binary under
   `/run/kube-ssh/extensions` (mounted read-only in the target) and
   `ssh_extension` allowed (`request_type=x11-req`):
   - native `ssh -X` and `kube-ssh-desktop` X11 both display windows;
   - `DISPLAY` and `XAUTHORITY` are injected into `shell` and `exec`, and
     multiple applications support up to 64 streams;
   - after `shell` exits, `ext.session_closed` stops the listener and removes
     `Xauthority`; existing windows continue until the connection closes, and
     the process group is reclaimed on disconnect. A duplicate `x11-req` in one
     session is rejected; different sessions own independent displays.
3. **Rust Wayland extension and two-layer cleanup.** With a Rust `wayland`
   binary under the extension root, a
   `subsystems/wayland@xiaoshiai.cn` symlink, and `ssh_extension` allowed
   (`subsystem=wayland@xiaoshiai.cn`):
   - a missing extension produces an SSH channel failure, not a non-zero
     `exit-status`;
   - a ready extension passes the initialization payload through `ext.stream`
     and starts the GNOME Wayland runtime;
   - closing only the subsystem while the SSH connection stays open makes the
     agent observe stream EOF and clean up `gnome-shell`, PipeWire,
     `dbus-daemon`, and `XDG_RUNTIME_DIR`;
   - closing the full SSH connection makes `helper exec-extension` reclaim the
     agent and its process group through `-pgid`.
4. **Kubernetes SAR authorization.** A Pod user with only `pods/exec`
   (`create`) permission through Kubernetes SAR passes `ssh_extension` for both
   `x11-req` and `wayland@xiaoshiai.cn`. External targets are unaffected by Pod
   SAR mapping.
5. **Security guardrails.**
   - An extension attempt to inject `LD_PRELOAD`, `PATH`, or `SSH_AUTH_SOCK`
     through `envOverrides` is rejected.
   - An extension attempt to open `auth-agent@openssh.com` or
     `forwarded-tcpip`, or to exceed 64 concurrent streams, is rejected.
   - An extension name of `../bin/sh`, a name containing `/`, or a symlink that
     escapes the extension root is rejected.
6. **No External Access regression.** External targets continue to pass
   unknown extensions through unchanged when `ssh_extension` is allowed.

## 11. Design trade-offs

| Alternative | Decision and rationale |
| --- | --- |
| Keep X11-specific code in the gateway and make only Wayland a passthrough extension | Rejected. It creates two extension shapes and protocols. One yamux four-primitive protocol removes all X11/Wayland code from the gateway while preserving native `ssh -X` compatibility. |
| Reuse Kubernetes `spdyrpc` as the gateway-to-extension protocol | Rejected. Kubernetes SPDY/3.1 lacks mature libraries outside Go, while `yamux` has mature Go and Rust implementations and a minimal frame format. |
| Add a separate extension capability | Rejected. The existing `ssh_extension` capability and structured `Attributes` cover all extensions, and Pod targets map to `pods/exec` in SAR without expanding the capability enum or CRD. |
| In-process extension interfaces, Go `.so` loading, or out-of-process gRPC extensions on the gateway | Rejected. Proxying an SSH state machine across processes is complex and Go `.so` loading is fragile. The controlled container directory plus helper PGID hosting is a simpler, language-neutral boundary. |
