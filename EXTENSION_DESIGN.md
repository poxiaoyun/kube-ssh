# Pod helper and container extensions

Each Pod SSH extension operation owns one helper execution. The Pod SSH adapter authorizes the operation and selects the built-in command or external entry. Built-in commands choose their stream mode before launch; external entries negotiate `stdio` or `yamux` on startup. Both paths use `Backend.ExecHelper`. The API Server and CRI backends supply stdin, stdout, stderr, cancellation, and process exit status; the adapter owns readiness, yamux, and SSH channel mapping. Shell and Pod-local port forwarding retain their existing backend paths.

## Direct stdio

Startup waits for the helper reply or for its exec stream to close.

- `sftp` and `scp` use their native byte protocols on stdin/stdout. Diagnostics use stderr and the gateway sends the helper's process status as the SSH `exit-status`.
- `dial --host HOST --port PORT` dials from the target container network namespace. The helper sends one bounded readiness reply before any TCP data. The gateway consumes the reply before confirming the SSH `direct-tcpip` channel. A failed dial produces `CHANNEL_OPEN_FAILURE` with a reason. Pod-local connection forwarding continues to use the existing Kubernetes port-forward backend.
- An external entry that selects `stdio` receives its operation setup on stdin and replies on stdout before raw bytes begin. An inbound channel owns that one channel; a request is one-shot and closes the exec after the reply; a subsystem carries its protocol on process stdio.

## Operations with reverse streams

Agent forwarding, remote TCP forwarding, and external entries that select `yamux` use one yamux session over the exec's stdin/stdout. The gateway opens the first stream and performs setup. The process opens one stream for each accepted listener connection. The gateway opens the corresponding SSH channel and returns its result on that same stream. After the reply both sides proxy the application bytes directly. [The wire contract](extension-protocol/PROTOCOL.md) specifies the mode handshake, bounded prefixes, and metadata.

The originating operation owns the exec and authorization scope. The gateway accepts reverse streams, opens the corresponding SSH channel, forwards both directions, and owns listener stop acknowledgement. Each request handler interprets its setup result and supplies the mapping from child metadata to SSH channel type and extra data. TCP forwarding, agent forwarding, and X11 have fixed SSH channel types; other external entries may open non-reserved types. The gateway limits concurrent reverse streams per SSH connection. A refused child channel closes its own stream without interrupting unrelated channels.

The gateway authorizes each Pod SSH operation before running it and audits the
result. The authorization callback receives the operation and the run function;
denying the operation prevents its effects and returns the denial reason. For a
listener request the result is listener startup and the listener then runs
independently. For a subsystem the result includes its process exit status.

The SSH session owns request listeners such as X11 and agent forwarding. A successful `tcpip-forward` owns its own listener until canceled or disconnected. When the session ends, it stops its listeners and closes the window queue. Stopping a listener half-closes the first stream. The helper stops accepting and acknowledges by closing its write side; active child connections drain independently. Closing the entire SSH connection cancels the execs and their streams. An external subsystem in yamux mode uses the first stream for primary bytes after setup; in stdio mode process stdio carries them. Its process owns that operation alone.

`--extension-listener-stop-timeout` bounds the wait for the listener's stop
acknowledgement (default `5s`).

## External entry hosting

`kube-ssh-helper exec-extension --kind KIND --name NAME` starts an executable under the configured extension roots. Roots default to `/run/kube-ssh/extensions` and `/usr/libexec/kube-ssh/extensions`, in that order. Each root may contain `requests/`, `subsystems/`, and `channels/`. A name selects a regular executable inside the root after symlink resolution. Install entries in a read-only directory when possible. Built-in SSH operations keep their own routing and capability labels; external entries require `ssh_extension`.

The helper passes stdin/stdout through and keeps stderr separate. The gateway and external entry exchange a bounded `Hello`/`Mode` handshake before the operation; the helper does not interpret it. External processes run as the container user in their own process group. The helper reclaims the process group on cancellation; extensions clean up their own resources when a listener stops or the process exits. The gateway validates environment overrides before acknowledging the SSH request. The configured allowlist and mandatory denylist apply; only authorized agent forwarding sets `SSH_AUTH_SOCK`. Audit records operation and connection metadata, not protocol payloads, tokens, or environment values.

For X11, `requests/x11-req` receives the raw SSH request, establishes a display and Xauthority, and returns validated `DISPLAY` and `XAUTHORITY` overrides. Each X11 connection opens an `x11` stream with the standard origin data. For an external subsystem in yamux mode, the first stream carries its application protocol after successful setup. Unknown global requests remain unsupported on the Pod path. External targets continue to use upstream SSH passthrough.
