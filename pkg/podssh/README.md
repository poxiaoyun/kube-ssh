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
same session. The adapter's extension paths use `Backend.ExecHelper` to run
built-in and external entries. SFTP, SCP, and non-loopback dialing use direct
stdio. External entries negotiate `stdio` or `yamux` on their own helper exec;
built-in reverse operations use yamux. The adapter rejects unsupported messages
and leaves upstream SSH to SSH Proxy.
