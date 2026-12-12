# kube-ssh extension protocol

This module is the binary wire contract between the `kube-ssh` gateway and a
container extension. It depends only on `yamux` and the Go standard library.
It has no dependency on the gateway, the Pod backend, SSH packages, or
Kubernetes packages.

The protocol specification is in [PROTOCOL.md](PROTOCOL.md).

## Module layout

```text
extension-protocol/
  client.go    Gateway-side session, requests, and channel opens
  server.go    Extension-side server and request dispatch
  channel.go   Channel and IncomingChannel lifecycle
  request.go   Request and channel-open inputs
  stream.go    stream adapter, yamux wiring, and stdio connection
  errors.go    Protocol errors and status codes
  frame.go     frame header, frame types, frame reader/writer
  codec.go     BytesReader, BytesWriter, and TLV field encoding
  message.go   typed control messages and channel headers
```

All files belong to one package, `extensionprotocol`:

- `client.go` and `server.go` own the yamux session, control stream, request
  correlation, channel opens, and stream lifecycle.
- `frame.go`, `codec.go`, and `message.go` implement the binary encoding used by
  the client and server. Callers use `Client`, `Request`, and `OpenChannel`.

## Client example

The gateway uses `Client` after starting the helper process. The helper process
exposes its stdin and stdout as the extension transport.

```go
package gateway

import (
    "context"
    "errors"
    "io"
    "log/slog"

    extensionprotocol "xiaoshiai.cn/kube-ssh/extension-protocol"
)

type helperProcess interface {
    Conn() io.ReadWriteCloser
}

func runSCP(
    ctx context.Context,
    helper helperProcess,
    sshClient io.ReadWriteCloser,
    stdin io.Reader,
    stdout io.Writer,
    x11Payload []byte,
    scpCommand []byte,
) error {
    client, err := extensionprotocol.NewClient(
        ctx,
        helper.Conn(),
        func(_ context.Context, channel *extensionprotocol.IncomingChannel) {
            if channel.ChannelType != "x11" {
                _ = channel.Reject(extensionprotocol.ErrorPermissionDenied, "unsupported reverse channel")
                return
            }
            if err := channel.Confirm(); err != nil {
                return
            }
            defer channel.Close()

            go func() {
                _, _ = io.Copy(channel, sshClient)
                _ = channel.CloseWrite()
            }()
            _, _ = io.Copy(sshClient, channel)
        },
    )
    if err != nil {
        return err
    }
    defer client.Close()

    const sessionID = "s-1"
    authChannelID := client.AllocateChannelID()

    reply, err := client.Request(ctx, extensionprotocol.RequestInput{
        ChannelID:   authChannelID,
        SessionID:   sessionID,
        RequestType: "x11-req",
        Payload:     x11Payload,
    })
    if err != nil {
        return err
    }
    if !reply.Accepted {
        return errors.New("x11 forwarding rejected")
    }
    slog.Info("x11 ready", "display", reply.EnvOverrides["DISPLAY"])

    scp, err := client.OpenChannel(ctx, extensionprotocol.ChannelOpenRequest{
        ChannelType: "scp",
        SessionID:   sessionID,
        Data:        scpCommand, // built-in SCP argv encoding
    })
    if err != nil {
        return err
    }
    defer scp.Close()

    go func() {
        _, _ = io.Copy(scp, stdin)
        _ = scp.CloseWrite()
    }()
    _, _ = io.Copy(stdout, scp)

    exitCode := 0
    select {
    case code, ok := <-scp.Exit:
        if ok {
            exitCode = code
        }
    case <-ctx.Done():
        return ctx.Err()
    }
    slog.Info("scp finished", "exit_code", exitCode)
    return client.NotifySessionClosed(sessionID)
}
```

`authChannelID` is the authorization channel. The extension uses it as
`ParentChannelID` when it opens reverse X11 channels. `AllocateChannelID`
reserves an odd ID from the same sequence as `OpenChannel`, so the request and
its data channels cannot collide.

## Server example

The extension side implements `ServerHandler` and runs `Serve` over its stdin
and stdout.

```go
package main

import (
    "context"
    "errors"
    "io"
    "log/slog"
    "os"
    "os/signal"
    "sync"
    "syscall"

    extensionprotocol "xiaoshiai.cn/kube-ssh/extension-protocol"
)

type handler struct {
    mu      sync.Mutex
    parents map[string]uint32
}

func newHandler() *handler {
    return &handler{parents: make(map[string]uint32)}
}

func (h *handler) HandleRequest(_ context.Context, _ extensionprotocol.ServerConn, input extensionprotocol.RequestInput) extensionprotocol.RequestReply {
    if input.RequestType != "x11-req" {
        return extensionprotocol.RequestReply{}
    }
    h.mu.Lock()
    h.parents[input.SessionID] = input.ChannelID
    h.mu.Unlock()
    return extensionprotocol.RequestReply{
        Accepted: true,
        EnvOverrides: map[string]string{
            "DISPLAY":    "127.0.0.1:10.0",
            "XAUTHORITY": "/tmp/kube-ssh-xauth",
        },
    }
}

func (h *handler) HandleSessionClosed(sessionID string) {
    h.mu.Lock()
    delete(h.parents, sessionID)
    h.mu.Unlock()
}

func (h *handler) HandleChannelOpen(_ context.Context, _ extensionprotocol.ServerConn, channel *extensionprotocol.IncomingChannel) {
    switch channel.ChannelType {
    case "echo":
        if err := channel.Confirm(); err != nil {
            return
        }
        defer channel.Close()
        _, _ = io.Copy(channel, channel)
    default:
        _ = channel.Reject(extensionprotocol.ErrorNotFound, "unsupported channel")
    }
}

func (h *handler) openX11(ctx context.Context, conn extensionprotocol.ServerConn, sessionID string, app io.ReadWriteCloser, origin []byte) error {
    h.mu.Lock()
    parent, ok := h.parents[sessionID]
    h.mu.Unlock()
    if !ok {
        return errors.New("x11 request was not accepted for this session")
    }

    channel, err := conn.OpenChannel(ctx, parent, "x11", origin)
    if err != nil {
        return err
    }
    defer channel.Close()

    go func() {
        _, _ = io.Copy(channel, app)
        _ = channel.CloseWrite()
    }()
    _, err = io.Copy(app, channel)
    return err
}

func main() {
    ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
    defer stop()

    conn := extensionprotocol.NewStdioConn(os.Stdin, os.Stdout)
    if err := extensionprotocol.Serve(ctx, conn, newHandler()); err != nil {
        slog.Error("run extension", "err", err)
        os.Exit(1)
    }
}
```

Notes:

- `HandleRequest` receives the authorization `ChannelID`; store it when the
  operation can open reverse channels.
- `HandleChannelOpen` receives gateway-opened data channels. Call `Confirm` or
  `Reject` before reading or writing.
- `Channel` and `IncomingChannel` implement `io.ReadWriteCloser` and
  `CloseWrite`.
- `Channel.Exit` carries the exit code for a session channel.
- The gateway allocates odd channel IDs; the extension allocates even channel
  IDs.
- The wire protocol has no version negotiation. Both sides must use the same
  module release.

## Integration

The gateway, helper, and desktop extension import this module. During local
development the root module can use a `replace` directive:

```text
require xiaoshiai.cn/kube-ssh/extension-protocol v0.0.0
replace xiaoshiai.cn/kube-ssh/extension-protocol => ./extension-protocol
```

The module version is a Go module version. The wire protocol has no version
field; all ends must use a matching release.
