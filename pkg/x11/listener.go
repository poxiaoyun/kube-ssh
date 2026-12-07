package x11

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
)

const (
	displayBasePort = 6000
	displayFirst    = 10
	displayLast     = 63
	maxStreams      = 64
)

// Listen creates one loopback X11 display and its private Xauthority file.
func Listen(req Request) (*Listener, error) {
	return listen(req, displayPorts(), maxStreams)
}

func displayPorts() []int {
	ports := make([]int, 0, displayLast-displayFirst+1)
	for display := displayFirst; display <= displayLast; display++ {
		ports = append(ports, displayBasePort+display)
	}
	return ports
}

func listen(req Request, ports []int, max int) (*Listener, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	for _, port := range ports {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		listener, err := newListener(ln, port-displayBasePort, req, max)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		return listener, nil
	}
	return nil, ErrNoDisplay
}

func newListener(ln net.Listener, display int, req Request, max int) (*Listener, error) {
	dir, err := os.MkdirTemp("", "kube-ssh-x11-")
	if err != nil {
		return nil, fmt.Errorf("create X11 authority directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("secure X11 authority directory: %w", err)
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "localhost"
	}
	path, err := writeAuthority(dir, hostname, display, req.Protocol, req.Cookie)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &Listener{
		listener:       ln,
		display:        fmt.Sprintf("127.0.0.1:%d.%d", display, req.Screen),
		authorityDir:   dir,
		xauthorityPath: path,
		single:         req.SingleConnection,
		maxStreams:     max,
		active:         make(map[*trackedStream]struct{}),
	}, nil
}

// Listener owns one loopback display and its Xauthority file.
type Listener struct {
	mu             sync.Mutex
	listener       net.Listener
	display        string
	authorityDir   string
	xauthorityPath string
	single         bool
	maxStreams     int
	active         map[*trackedStream]struct{}
	stopped        bool
	closed         bool
	stopOnce       sync.Once
	closeOnce      sync.Once
}

// Display returns the full DISPLAY value, for example 127.0.0.1:10.0.
func (l *Listener) Display() string { return l.display }

// XauthorityPath returns the Xauthority file created for this display.
func (l *Listener) XauthorityPath() string { return l.xauthorityPath }

// Accept waits for one container-side X11 client connection.
func (l *Listener) Accept(ctx context.Context) (Stream, Origin, error) {
	if err := ctx.Err(); err != nil {
		_ = l.StopAccepting()
		return nil, Origin{}, err
	}
	stopOnContext := context.AfterFunc(ctx, func() { _ = l.StopAccepting() })
	defer stopOnContext()

	for {
		l.mu.Lock()
		if l.closed || l.stopped {
			l.mu.Unlock()
			return nil, Origin{}, ErrStopped
		}
		ln := l.listener
		l.mu.Unlock()

		conn, err := ln.Accept()
		if err != nil {
			l.mu.Lock()
			stopped := l.stopped
			closed := l.closed
			l.mu.Unlock()
			if stopped || closed {
				return nil, Origin{}, ErrStopped
			}
			return nil, Origin{}, err
		}
		tcpConn, ok := conn.(*net.TCPConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		stream, ok, reason := l.track(tcpConn)
		if !ok {
			_ = conn.Close()
			if reason != nil {
				return nil, Origin{}, reason
			}
			continue
		}
		if l.single {
			_ = l.StopAccepting()
		}
		return stream, originFromConn(conn), nil
	}
}

func (l *Listener) track(conn *net.TCPConn) (*trackedStream, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.stopped {
		return nil, false, nil
	}
	if len(l.active) >= l.maxStreams {
		return nil, false, ErrConnectionLimit
	}
	stream := &trackedStream{conn: conn, listener: l}
	l.active[stream] = struct{}{}
	return stream, true, nil
}

func (l *Listener) untrack(stream *trackedStream) {
	l.mu.Lock()
	delete(l.active, stream)
	l.mu.Unlock()
}

// StopAccepting closes the listener and removes Xauthority. Active streams stay
// open. It is idempotent.
func (l *Listener) StopAccepting() error {
	l.stopOnce.Do(func() {
		l.mu.Lock()
		l.stopped = true
		ln := l.listener
		dir := l.authorityDir
		l.authorityDir = ""
		l.mu.Unlock()
		if ln != nil {
			_ = ln.Close()
		}
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	})
	return nil
}

// Close closes the listener and every active stream. It is idempotent.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		_ = l.StopAccepting()
		l.mu.Lock()
		l.closed = true
		active := make([]*trackedStream, 0, len(l.active))
		for stream := range l.active {
			active = append(active, stream)
		}
		l.active = nil
		l.mu.Unlock()
		for _, stream := range active {
			_ = stream.Close()
		}
	})
	return nil
}

type trackedStream struct {
	conn     *net.TCPConn
	listener *Listener
	once     sync.Once
}

func (s *trackedStream) Read(p []byte) (int, error) { return s.conn.Read(p) }

func (s *trackedStream) Write(p []byte) (int, error) { return s.conn.Write(p) }

func (s *trackedStream) Close() error {
	err := s.conn.Close()
	s.once.Do(func() { s.listener.untrack(s) })
	return err
}

func (s *trackedStream) CloseWrite() error {
	return s.conn.CloseWrite()
}

func originFromConn(conn net.Conn) Origin {
	host, portText, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return Origin{}
	}
	port, err := strconv.ParseUint(portText, 10, 32)
	if err != nil {
		return Origin{Host: host}
	}
	return Origin{Host: host, Port: uint32(port)}
}

var _ Forward = (*Listener)(nil)
var _ Stream = (*trackedStream)(nil)
