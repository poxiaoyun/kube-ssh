package backend

import "testing"

func TestIsPodLoopbackHost(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{want: true},
		{host: "localhost", want: true},
		{host: "127.0.0.1", want: true},
		{host: "::1", want: true},
		{host: "kubernetes.default.svc"},
		{host: "10.0.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got := IsPodLoopbackHost(tt.host)
			if got != tt.want {
				t.Fatalf("IsPodLoopbackHost(%q) = %t, want %t", tt.host, got, tt.want)
			}
		})
	}
}
