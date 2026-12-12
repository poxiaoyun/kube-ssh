package extensionprotocol

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestInitiateAndAcceptMode(t *testing.T) {
	for _, mode := range []string{ModeStdio, ModeYamux} {
		t.Run(mode, func(t *testing.T) {
			gateway, extension := net.Pipe()
			defer gateway.Close()
			defer extension.Close()

			type accepted struct {
				hello Hello
				mode  string
				err   error
			}
			result := make(chan accepted, 1)
			go func() {
				hello, got, err := Accept(extension, func(hello Hello) (string, error) {
					if hello.Protocol != Version {
						return "", errors.New("unexpected protocol")
					}
					return mode, nil
				})
				result <- accepted{hello: hello, mode: got, err: err}
			}()

			want := Hello{Protocol: Version, Kind: "subsystems", Name: "wayland"}
			got, err := Initiate(gateway, want)
			if err != nil {
				t.Fatalf("Initiate() error = %v", err)
			}
			if got != mode {
				t.Fatalf("Initiate() mode = %q, want %q", got, mode)
			}
			acceptedValue := <-result
			if acceptedValue.err != nil {
				t.Fatalf("Accept() error = %v", acceptedValue.err)
			}
			if acceptedValue.hello != want || acceptedValue.mode != mode {
				t.Fatalf("Accept() = %#v/%q, want %#v/%q", acceptedValue.hello, acceptedValue.mode, want, mode)
			}
		})
	}
}

func TestWriteModeRejectsUnknownMode(t *testing.T) {
	gateway, extension := net.Pipe()
	defer gateway.Close()
	defer extension.Close()

	if err := WriteMode(extension, "unknown"); err == nil {
		t.Fatal("WriteMode() error = nil, want error")
	}
}

func TestAcceptPropagatesChooseError(t *testing.T) {
	gateway, extension := net.Pipe()
	defer gateway.Close()
	defer extension.Close()

	wantErr := errors.New("mode rejected")
	initErr := make(chan error, 1)
	go func() {
		_, err := Initiate(gateway, Hello{Protocol: Version, Kind: "subsystems", Name: "wayland"})
		initErr <- err
	}()
	if _, _, err := Accept(extension, func(Hello) (string, error) {
		return "", wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("Accept() error = %v, want %v", err, wantErr)
	}
	if err := <-initErr; err == nil || !strings.Contains(err.Error(), wantErr.Error()) {
		t.Fatalf("Initiate() error = %v, want %v", err, wantErr)
	}
}
