# podssh/backend/helper

The helper runs inside the target container. Its `scp`, `sftp`, and `dial`
commands use stdio directly. `agent` and `forward` run one listener each and use
yamux over stdio to relay accepted connections. See the
[wire contract](../../../../extension-protocol/PROTOCOL.md).

`exec-extension` resolves an external entry under the configured roots and
passes through the byte streams. The gateway and external entry exchange the
mode handshake directly; the helper does not interpret it. The helper starts
the entry in its own process group and sends SIGTERM followed by SIGKILL after
the grace period when the operation is canceled.
