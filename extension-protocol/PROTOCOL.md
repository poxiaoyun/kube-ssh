# kube-ssh extension binary protocol

This document defines the binary wire protocol between the `kube-ssh` gateway
and a container extension. It applies to the trusted built-in extension core and
to external extension executables.

The protocol runs on one `yamux` session:

- `yamux` stream `0` is the control stream.
- `yamux` streams `1..N` are data streams.

`yamux` owns multiplexing, flow control, stream close, and raw byte transfer.
This protocol defines only the control frames and the first frame of each data
stream. Bulk data is never framed again.

The wire protocol has no version field and no handshake. The gateway, helper,
and extension must be built against the same module release.

## 1. Design references

The layout deliberately reuses established binary protocol patterns:

| Part | Reference |
| --- | --- |
| Frame header | MQTT/QUIC-style variable-byte integers for length and channel identity |
| Channel lifecycle | SSH RFC 4254: channel open, open confirmation, open failure, request, success, failure, exit-status |
| Field encoding | TLS extensions and AMQP field tables: tag, length, value |
| Numeric error codes | gRPC status codes |
| Channel ID allocation | HTTP/2: initiator assigns IDs, parity separates directions, zero is reserved |

SSH's binary packet format (RFC 4253) uses packet length, padding length,
payload, random padding, and a MAC. That padding and MAC exist because the SSH
transport provides encryption and integrity. This protocol runs inside the
helper exec stream, which is already authenticated and encrypted. It therefore
has no padding and no MAC.

## 2. Frame format

Every frame starts with this variable-length header followed by `Length` bytes
of payload:

```text
 +-----------+-----------+----------------------+----------------------+---------+
 | Type (u8) | Flags(u8) | Channel ID (uvarint) | Length (uvarint)     | Payload |
 +-----------+-----------+----------------------+----------------------+---------+
```

| Field | Encoding | Meaning |
| --- | --- | --- |
| `Type` | `u8` | Frame type |
| `Flags` | `u8` | Type-specific flags; zero when unused |
| `Channel ID` | `uvarint` | Channel or connection identity, maximum 31 bits |
| `Length` | `uvarint` | Payload size in bytes |

`Channel ID` zero identifies connection-level frames. Nonzero values identify
channels.

`uvarint` is an unsigned LEB128 integer, the same encoding MQTT uses for its
remaining length. It occupies one byte for values below 128.

The maximum payload is 16 KiB. Bulk data is carried by yamux streams, not by
extension frames. Receivers reject a larger payload with `RESOURCE_EXHAUSTED`.

## 3. Primitive encoding

All integers are unsigned and big endian.

| Type | Encoding |
| --- | --- |
| `u8` | 1 byte |
| `u16` | 2 bytes |
| `u32` | 4 bytes |
| `u64` | 8 bytes |
| `string` | `uvarint` byte length followed by UTF-8 bytes |
| `blob` | `uvarint` byte length followed by raw bytes |

An empty string is encoded as `00`. A blob may be empty.

## 4. TLV fields

A message payload is a sequence of fields:

```text
 +--------+---------------------+---------------------------+
 | Tag(8) | Length (uvarint)    | Value (Length bytes)      |
 +--------+---------------------+---------------------------+
```

- `Tag` is one byte.
- `Length` is a `uvarint`.
- `Value` is interpreted according to the field.
- Unknown tags are skipped.
- A repeated scalar tag is a protocol error.
- Repeated `ENV` fields are allowed.

Defined tags:

| Tag | Name | Value type | Used by |
| --- | --- | --- | --- |
| `0x01` | `REQUEST_ID` | `u64` | `CHANNEL_REQUEST`, `CHANNEL_SUCCESS`, `CHANNEL_FAILURE` |
| `0x02` | `SESSION_ID` | `string` | `CHANNEL_OPEN`, `CHANNEL_REQUEST`, `SESSION_CLOSE` |
| `0x03` | `CHANNEL_TYPE` | `string` | `CHANNEL_OPEN` |
| `0x04` | `REQUEST_TYPE` | `string` | `CHANNEL_REQUEST` |
| `0x05` | `PARENT_CHANNEL_ID` | `u32` | `CHANNEL_OPEN` |
| `0x06` | `DATA` | `blob` | `CHANNEL_OPEN` |
| `0x07` | `PAYLOAD` | `blob` | `CHANNEL_REQUEST`, `CHANNEL_SUCCESS` |
| `0x08` | `ERROR_CODE` | `u16` | `CHANNEL_OPEN_FAILURE`, `CHANNEL_FAILURE` |
| `0x09` | `ERROR_MESSAGE` | `string` | `CHANNEL_OPEN_FAILURE`, `CHANNEL_FAILURE` |
| `0x0A` | `EXIT_CODE` | `u32` | `CHANNEL_EXIT` |
| `0x0B` | `ENV` | nested `string name, string value` | `CHANNEL_SUCCESS` |

`REQUEST_ID`, `SESSION_ID`, and `CHANNEL_ID` have separate meanings:

| Identifier | Scope | Owner |
| --- | --- | --- |
| `REQUEST_ID` | One control request/response pair | Gateway |
| `SESSION_ID` | One SSH session | Gateway |
| `CHANNEL_ID` | One channel, including an authorization channel | Channel opener |

`REQUEST_ID` is not an authorization token. `CHANNEL_ID` is.

## 5. Frame types

| Value | Name | Direction | Payload |
| --- | --- | --- | --- |
| `0x01` | `CHANNEL_OPEN` | Both | Channel open fields |
| `0x02` | `CHANNEL_OPEN_CONFIRM` | Both | Empty |
| `0x03` | `CHANNEL_OPEN_FAILURE` | Both | `ERROR_CODE`, optional `ERROR_MESSAGE` |
| `0x04` | `CHANNEL_REQUEST` | Gateway to extension | Request fields |
| `0x05` | `CHANNEL_SUCCESS` | Extension to gateway | `REQUEST_ID`, optional `PAYLOAD`, repeated `ENV` |
| `0x06` | `CHANNEL_FAILURE` | Extension to gateway | `REQUEST_ID`, `ERROR_CODE`, optional `ERROR_MESSAGE` |
| `0x07` | `CHANNEL_EXIT` | Extension to gateway | `EXIT_CODE` |
| `0x08` | `SESSION_CLOSE` | Gateway to extension | `SESSION_ID` |

Values `0x09..0x7F` are reserved. Values `0x80..0xFF` are private use.

`Flags` is zero for every frame in this protocol. Receivers ignore unknown flags.

`CHANNEL_REQUEST`, `CHANNEL_SUCCESS`, `CHANNEL_FAILURE`, `CHANNEL_EXIT`, and
`SESSION_CLOSE` travel on the control stream. `CHANNEL_OPEN`,
`CHANNEL_OPEN_CONFIRM`, and `CHANNEL_OPEN_FAILURE` travel on the new data
stream they create or confirm.

## 6. Channel model

### 6.1 Channel IDs

- `0` is the connection-level control channel.
- The gateway allocates odd IDs.
- The extension allocates even IDs.
- IDs increase monotonically within the connection.
- An ID is never reused.

The opener owns the ID. Only `CHANNEL_OPEN` allocates an ID and is checked
against the sender's parity. Every other frame uses the channel ID assigned by
the opener, so confirmations, requests, responses, and exit frames do not
re-check parity.

### 6.2 Authorization channel

A session or global request allocates a channel ID for the operation even when
no data stream follows. This is the authorization channel.

- `CHANNEL_REQUEST` carries it in the frame header.
- A reverse `CHANNEL_OPEN` references it in `PARENT_CHANNEL_ID`.
- `CHANNEL_SUCCESS` and `CHANNEL_FAILURE` carry it in the frame header.

The gateway binds `(extension entry, authorization channel ID)` to the channel
types that operation may open.

### 6.3 Data channel

For SFTP, SCP, and local dial, the gateway opens a new `yamux` stream and sends:

1. `CHANNEL_OPEN` with a new odd channel ID.
2. The extension responds with `CHANNEL_OPEN_CONFIRM` or
   `CHANNEL_OPEN_FAILURE`.
3. Raw bytes flow until either side closes the `yamux` stream.

### 6.4 Reverse channel

For X11, agent forwarding, and remote forwarding, the extension opens a new
`yamux` stream and sends:

1. `CHANNEL_OPEN` with a new even channel ID and `PARENT_CHANNEL_ID` set to the
   authorization channel.
2. The gateway validates the parent and the channel type, then responds with
   `CHANNEL_OPEN_CONFIRM` or `CHANNEL_OPEN_FAILURE`.
3. Raw bytes flow until either side closes the `yamux` stream.

### 6.5 Session close

`SESSION_CLOSE` is sent on the control stream with channel ID zero. It releases
session-scoped state. Open data streams continue.

## 7. Message layouts

### 7.1 `CHANNEL_OPEN`

| Field | Required | Notes |
| --- | --- | --- |
| `CHANNEL_TYPE` | yes | `sftp`, `scp`, `dial`, `x11`, `auth-agent@openssh.com`, `forwarded-tcpip`, an external subsystem name, or a custom channel type |
| `SESSION_ID` | no | Present for session-scoped channels |
| `PARENT_CHANNEL_ID` | no | Present for reverse channels |
| `DATA` | no | Channel-specific bytes |

### 7.2 `CHANNEL_OPEN_CONFIRM`

No fields.

### 7.3 `CHANNEL_OPEN_FAILURE`

| Field | Required |
| --- | --- |
| `ERROR_CODE` | yes |
| `ERROR_MESSAGE` | no |

### 7.4 `CHANNEL_REQUEST`

| Field | Required | Notes |
| --- | --- | --- |
| `REQUEST_ID` | yes | Unique per connection |
| `REQUEST_TYPE` | yes | SSH request name |
| `SESSION_ID` | no | Omit for global requests |
| `PAYLOAD` | no | Raw SSH request payload |

`CHANNEL_REQUEST` is sent on the control stream. The frame's channel ID is the
authorization channel.

### 7.5 `CHANNEL_SUCCESS`

| Field | Required | Notes |
| --- | --- | --- |
| `REQUEST_ID` | yes | Same as the request |
| `PAYLOAD` | no | Raw SSH reply payload |
| `ENV` | no | Repeated environment override |

`ENV` value encoding:

```text
string name
string value
```

Duplicate `ENV` names are a protocol error.

### 7.6 `CHANNEL_FAILURE`

| Field | Required |
| --- | --- |
| `REQUEST_ID` | yes |
| `ERROR_CODE` | yes |
| `ERROR_MESSAGE` | no |

### 7.7 `CHANNEL_EXIT`

| Field | Required |
| --- | --- |
| `EXIT_CODE` | yes |

The frame's channel ID is the data channel. `CHANNEL_EXIT` is required for
`channelType="scp"` and optional for other types.

### 7.8 `SESSION_CLOSE`

| Field | Required |
| --- | --- |
| `SESSION_ID` | yes |

The frame's channel ID is zero.

## 8. Built-in channel data

`DATA` is opaque to the protocol. Built-in channels use these encodings:

| Channel type | `DATA` encoding |
| --- | --- |
| `sftp` | empty |
| `scp` | `u16 argc` followed by `argc` `string` values (argv) |
| `dial` | `string host` followed by `u32 port` |
| `x11` | raw X11 originator bytes |
| `auth-agent@openssh.com` | empty |
| `forwarded-tcpip` | raw SSH channel extra data |
| external subsystem | empty |
| custom channel | raw SSH channel extra data |

## 9. Error codes

Error codes use the gRPC status names and stable numeric values:

| Value | Name | Meaning |
| --- | --- | --- |
| `0x0000` | `OK` | No error |
| `0x0001` | `INVALID_ARGUMENT` | Malformed or unsupported request |
| `0x0002` | `NOT_FOUND` | Entry or channel does not exist |
| `0x0003` | `PERMISSION_DENIED` | Policy rejected the operation |
| `0x0004` | `RESOURCE_EXHAUSTED` | Concurrency or size limit reached |
| `0x0005` | `UNAVAILABLE` | Extension is not running |
| `0x0006` | `INTERNAL` | Extension failure |
| `0x0007` | `CANCELLED` | Operation was canceled |

`ERROR_MESSAGE` is diagnostic text for logs. It is not used for control flow.

The gateway maps these values to SSH request failure or channel open failure.

## 10. Control flow

### 10.1 Request

```text
gateway                         extension
   | CHANNEL_REQUEST (id=1) -------> |
   | <------- CHANNEL_SUCCESS (id=1) |
```

or:

```text
   | <------- CHANNEL_FAILURE (id=1) |
```

The gateway may have multiple requests in flight. `REQUEST_ID` correlates them.

### 10.2 Data channel

```text
gateway                         extension
   | new yamux stream                |
   | CHANNEL_OPEN (channel=1) -----> |
   | <------ CHANNEL_OPEN_CONFIRM    |
   | <========= raw bytes =========> |
```

Failure:

```text
   | <------ CHANNEL_OPEN_FAILURE    |
```

### 10.3 Reverse channel

```text
extension                       gateway
   | new yamux stream                |
   | CHANNEL_OPEN (channel=2,        |
   |   parent=1) ------------------> |
   | <------ CHANNEL_OPEN_CONFIRM    |
   | <========= raw bytes =========> |
```

### 10.4 Exit and session close

```text
extension -> gateway  CHANNEL_EXIT (channel=1, exitCode=0)
gateway   -> extension SESSION_CLOSE (sessionId=s-1)
```

## 11. Examples

### 11.1 SFTP channel open

Gateway allocates channel `1`. Payload contains one `CHANNEL_TYPE` field with
value `sftp`:

```text
field:  03 04 73 66 74 70
frame:  01 00 01 06 | 03 04 73 66 74 70
        type flags channel length | channelType="sftp"
```

Extension confirms:

```text
02 00 01 00
type flags channel length
```

### 11.2 SCP channel open

`DATA` is `u16 argc` followed by strings. For `scp -t /tmp/file`:

```text
argc = 2
argv[0] = "-t"
argv[1] = "/tmp/file"

DATA = 00 02
       02 2d 74
       09 2f 74 6d 70 2f 66 69 6c 65
```

### 11.3 Dial channel open

`DATA` is `string host` followed by `u32 port`:

```text
DATA = 1e 65 63 68 6f 2e 64 65 66 61 75 6c 74 2e 73 76 63 2e 63 6c 75 73 74 65 72 2e 6c 6f 63 61 6c
       00 00 1f 90
```

The host length is 30; the port is 8080 (`0x00001F90`).

### 11.4 Exit

Channel `5`, exit code `0`:

```text
field:  0A 04 00 00 00 00
frame:  07 00 05 06 | 0A 04 00 00 00 00
```

## 12. Security invariants

- The gateway allocates every authorization channel ID.
- The gateway binds `(extension entry, authorization channel ID)` to allowed
  reverse channel types.
- A reverse channel without a valid `PARENT_CHANNEL_ID` is rejected.
- Channel ID parity prevents one side from opening the other side's ID space.
- `ENV` overrides pass the gateway's environment rules. `SSH_AUTH_SOCK` is
  accepted only for an authorized agent operation.
- Built-in channel types are served by the trusted `builtins/core` entry.
  External entries resolve only from the configured extension roots.
