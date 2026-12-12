# Helper stream support

This module shares the bounded byte prefixes and stdio adapters used by the
kube-ssh gateway, helper, and external extension executables. It does not
provide handler dispatch or an extension client/server framework.

See [the wire contract](PROTOCOL.md) for the mode handshake, startup replies,
reverse stream metadata, and shutdown. An external entry starts with
`Accept` to read the gateway's `Hello` and write its `Mode`; the gateway uses
`Initiate`. After the handshake, use `ReadPayload`/`WriteReply` for setup and
`WritePayload`/`ReadReply` on each reverse stream. `stdio` carries bytes on the
exec stream directly. `yamux` runs over `NewStdioConn(os.Stdin, os.Stdout)`
with `YamuxConfig()`; `WrapYamuxStream` supplies `CloseWrite` for half-closed
byte forwarding.
