# podssh/backend/helper

This package owns the trusted built-in extension core and external extension
hosting. The helper runs in the target container. Its built-in core provides
SFTP, SCP, container-network dialing, remote forwarding, and agent forwarding.
External entries under the configured extension roots run as child processes.
The extension wire protocol and client/server live in the `extension-protocol` module.

`RunExecExtension` resolves one entry under the configured extension roots,
starts it in its own process group with `Pdeathsig`, forwards stdin/stdout, and
stops the group with SIGTERM followed by SIGKILL after the grace period.
`--kind builtins --name core` runs `ServeBuiltin` in-process instead.

`RunSFTP`, `RunSCP`, and `RunDial` operate on one bidirectional stream and are
called by the built-in core. Closing the stream must unblock pending reads and
writes so cancellation stops protocol work. `RunExecExtension` takes ownership
of the helper stdio streams.
