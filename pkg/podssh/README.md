# podssh

`podssh` is the complete connection protocol adapter for SSH access to a Pod
that does not require target-side `sshd`. Construct a `Protocol` with the
resolved target, `backend.Backend`, shared operation callback, stream metrics
recorder, default shell, and environment policy. Send every channel and global
request for that connection to the protocol and call `Close` when the
connection ends.

The adapter implements shell, exec, SFTP, SCP, direct TCP/IP, remote forwarding,
agent forwarding, container extensions, PTY, environment, signal, and
window-change behavior. Non-built-in session requests, subsystems, and channels
route to an executable under the configured extension roots; extension
environment overrides are injected into later shell or exec commands in the
same session. Built-in SFTP, SCP, local dialing, agent forwarding, and remote
forwarding use the same extension stream protocol through the helper's
in-process built-in core. The adapter rejects unsupported protocol messages and
never connects to an upstream SSH endpoint.
