package helper_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
)

func TestRunListener(t *testing.T) {
	for _, tc := range []struct {
		name       string
		command    string
		disconnect bool
	}{
		{name: "agent", command: "agent"},
		{name: "forward", command: "forward"},
		{name: "disconnect", command: "forward", disconnect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
			helperConn, gatewayConn := net.Pipe()
			done := make(chan error, 1)
			go func() { done <- helper.RunListener(ctx, tc.command, helperConn) }()
			mux, err := yamux.Client(gatewayConn, protocol.YamuxConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer mux.Close()
			control, err := mux.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			_ = control.SetDeadline(deadline)
			var request []byte
			if tc.command == "forward" {
				request = ssh.Marshal(struct {
					Host string
					Port uint32
				}{Host: "127.0.0.1"})
			}
			if err := protocol.WritePayload(control, request); err != nil {
				t.Fatal(err)
			}
			response, err := protocol.ReadReply(control)
			if err != nil {
				t.Fatal(err)
			}
			network, addr := "unix", string(response)
			if tc.command == "forward" {
				var reply struct{ Port uint32 }
				if err := ssh.Unmarshal(response, &reply); err != nil {
					t.Fatal(err)
				}
				network, addr = "tcp", net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(reply.Port), 10))
			} else {
				info, err := os.Stat(filepath.Dir(addr))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Fatalf("socket directory mode = %v, want 0700", info.Mode().Perm())
				}
			}
			var dialer net.Dialer
			app, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			_ = app.SetDeadline(deadline)
			stream, err := mux.AcceptStreamWithContext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.SetDeadline(deadline)
			origin, err := protocol.ReadPayload(stream)
			if err != nil {
				t.Fatal(err)
			}
			if tc.command == "forward" {
				var remote struct {
					Host string
					Port uint32
				}
				if err := ssh.Unmarshal(origin, &remote); err != nil {
					t.Fatal(err)
				}
				if local := app.LocalAddr().(*net.TCPAddr); remote.Host != local.IP.String() || remote.Port != uint32(local.Port) {
					t.Fatalf("origin = %+v, want %s", remote, local)
				}
			} else if len(origin) != 0 {
				t.Fatalf("agent origin = %x, want empty", origin)
			}
			if err := protocol.WriteReply(stream, nil, nil); err != nil {
				t.Fatal(err)
			}
			if tc.disconnect {
				if err := mux.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("app read after exec disconnect = %v, want EOF", err)
				}
				select {
				case <-done:
				case <-ctx.Done():
					t.Fatal("helper did not exit after exec disconnect")
				}
				return
			}
			if err := control.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("listener stop acknowledgement = %v, want EOF", err)
			}
			if conn, _ := dialer.DialContext(ctx, network, addr); conn != nil {
				_ = conn.Close()
				t.Fatal("listener still accepts after acknowledging stop")
			}
			if tc.command == "agent" {
				if _, err := os.Stat(filepath.Dir(addr)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("socket directory after stop: %v, want not exist", err)
				}
			}
			assertDataAfterStop(t, stream, app)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("helper did not exit after streams drained")
			}
		})
	}
}

func assertDataAfterStop(t *testing.T, stream *yamux.Stream, app net.Conn) {
	t.Helper()
	if _, err := io.WriteString(app, "from app"); err != nil {
		t.Fatal(err)
	}
	if err := app.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(stream); err != nil || string(got) != "from app" {
		t.Fatalf("read from app = %q, %v", got, err)
	}
	if _, err := io.WriteString(stream, "from gateway"); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(app); err != nil || string(got) != "from gateway" {
		t.Fatalf("read from gateway = %q, %v", got, err)
	}
}
