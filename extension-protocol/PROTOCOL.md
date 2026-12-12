# Helper stream formats

Exec supplies the two directions of a byte stream on stdin and stdout. Stderr is separate. Built-in helper commands select their stream mode before launch. Every external entry served by `exec-extension` negotiates its mode on startup.

## Bounded prefixes

A payload is a 16-bit big-endian length followed by exactly that many bytes, with a maximum of 16 KiB. A reply begins with status `0` (success) or `1` (failure) followed by a payload. A failure payload contains diagnostic text. Bulk data following successful setup is unframed.

## Mode negotiation

Before any operation setup or bulk data, the gateway and external entry exchange one bounded payload and one bounded reply:

1. The gateway writes a `Hello` payload:

   ```json
   {"protocol":"v4alpha1","kind":"subsystems","name":"wayland@xiaoshiai.cn"}
   ```

2. The extension writes a `Mode` reply:

   ```json
   {"stream":"stdio"}
   ```

   `stream` is `stdio` or `yamux`.

3. The same byte stream then carries the selected representation from the next byte.

`ReadPayload` and `ReadReply` read exactly one frame and never consume bytes beyond it, so an extension can switch to yamux immediately after writing the mode reply. A missing reply, an invalid mode, or an unknown mode fails the operation; there is no implicit fallback.

`stdio` has no reverse streams. `yamux` uses one yamux session and can carry reverse channels. Channels, requests, and subsystems accept both modes; a request that selects `stdio` is one-shot and cannot open reverse channels.

## Direct streams

SFTP and SCP use their own protocols from the first byte. `dial` writes a reply on stdout after connecting to the target; a success payload is empty. The gateway consumes the reply before copying TCP data.

For an external inbound channel, the gateway writes a setup payload containing
the SSH channel extra data to stdin. The extension writes a reply on stdout.
After success, stdio carries the raw channel bytes.

For an external request in `stdio` mode, the gateway writes the raw SSH request
payload and reads the reply and environment from stdout. The gateway then closes
the exec; the request cannot open reverse channels.

For an external subsystem in `stdio` mode, the gateway writes an empty setup
payload and reads an empty reply; process stdio then carries the subsystem
protocol.

## Reverse streams

1. After the mode reply, the gateway starts a yamux client and the extension starts a yamux server over the same exec stdio. The gateway opens the first stream, sends a setup payload, and reads a reply.
2. The listener opens a yamux stream for each accepted connection. It writes one metadata payload and reads a reply containing the SSH channel open result. On success the stream switches to raw application bytes in both directions.
3. For a request listener, gateway FIN on the first stream requests that it stop accepting. The listener stops, sends its own FIN on the first stream, and drains its active data streams. Closing the exec ends all streams. For a channel or subsystem, raw primary data follows setup on the first stream, and the process exit supplies the terminal result.

The `string` and `uint32` fields below follow SSH encoding (four-byte big-endian lengths for strings). All fields are in the listed order.

| Operation | Setup payload | Success payload | Reverse metadata |
| --- | --- | --- | --- |
| agent | empty | socket path bytes | empty; type is `auth-agent@openssh.com` |
| remote forwarding | SSH `tcpip-forward` payload | `uint32` actual port | origin `string`, origin `uint32`; type is `forwarded-tcpip` |
| external channel | SSH channel extra data | empty | same as external request |
| external request | raw SSH request payload | SSH `string` reply bytes and `string` environment bytes | SSH `string` channel type and `string` channel extra data |
| external subsystem | empty | empty | same as external request |

Environment bytes contain `NAME=VALUE` entries separated by NUL, with no trailing delimiter. The gateway validates entries before applying them. Successful reverse channel replies have empty payloads.

For `x11-req`, the external request's reverse metadata names `x11` and carries
the standard SSH origin `string` and `uint32`. The gateway rejects other
channel types for that request.
