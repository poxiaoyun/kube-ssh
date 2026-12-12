//go:build e2e

package e2e

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/pkg/sftp"
	cryptossh "golang.org/x/crypto/ssh"
)

// BenchmarkHelmSSH measures the deployed gateway through the chart Service.
// The Helm install and port-forward happen once; sub-benchmarks reuse them.
func BenchmarkHelmSSH(b *testing.B) {
	fixture := startHelmFixture(b)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.port))
	config := &cryptossh.ClientConfig{
		User:            fixture.user,
		Auth:            []cryptossh.AuthMethod{cryptossh.PublicKeys(fixture.signer)},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}

	b.Run("handshake", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			client, err := cryptossh.Dial("tcp", address, config)
			if err != nil {
				b.Fatalf("dial: %v", err)
			}
			if err := client.Close(); err != nil {
				b.Fatalf("close: %v", err)
			}
		}
	})

	b.Run("exec", func(b *testing.B) {
		client, err := cryptossh.Dial("tcp", address, config)
		if err != nil {
			b.Fatalf("dial: %v", err)
		}
		b.Cleanup(func() { _ = client.Close() })
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			session, err := client.NewSession()
			if err != nil {
				b.Fatalf("new session: %v", err)
			}
			if err := session.Run("true"); err != nil {
				b.Fatalf("exec: %v", err)
			}
			_ = session.Close()
		}
	})

	b.Run("sftp-upload", func(b *testing.B) {
		client, err := cryptossh.Dial("tcp", address, config)
		if err != nil {
			b.Fatalf("dial: %v", err)
		}
		b.Cleanup(func() { _ = client.Close() })
		sftpClient, err := sftp.NewClient(client)
		if err != nil {
			b.Fatalf("sftp client: %v", err)
		}
		b.Cleanup(func() { _ = sftpClient.Close() })
		file, err := sftpClient.Create("/dev/null")
		if err != nil {
			b.Fatalf("open upload target: %v", err)
		}
		chunk := make([]byte, 256<<10)
		b.SetBytes(int64(len(chunk)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := file.Write(chunk); err != nil {
				b.Fatalf("upload: %v", err)
			}
		}
		b.StopTimer()
		_ = file.Close()
	})

	b.Run("sftp-download", func(b *testing.B) {
		client, err := cryptossh.Dial("tcp", address, config)
		if err != nil {
			b.Fatalf("dial: %v", err)
		}
		b.Cleanup(func() { _ = client.Close() })
		sftpClient, err := sftp.NewClient(client)
		if err != nil {
			b.Fatalf("sftp client: %v", err)
		}
		b.Cleanup(func() { _ = sftpClient.Close() })
		file, err := sftpClient.Open("/dev/zero")
		if err != nil {
			b.Fatalf("open download source: %v", err)
		}
		chunk := make([]byte, 256<<10)
		b.SetBytes(int64(len(chunk)))
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := io.ReadFull(file, chunk); err != nil {
				b.Fatalf("download: %v", err)
			}
		}
		b.StopTimer()
		_ = file.Close()
	})

	b.Run("parallel-handshake-exec", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				client, err := cryptossh.Dial("tcp", address, config)
				if err != nil {
					b.Errorf("dial: %v", err)
					continue
				}
				session, err := client.NewSession()
				if err != nil {
					_ = client.Close()
					b.Errorf("new session: %v", err)
					continue
				}
				err = session.Run("true")
				_ = session.Close()
				_ = client.Close()
				if err != nil {
					b.Errorf("exec: %v", err)
				}
			}
		})
	})
}
