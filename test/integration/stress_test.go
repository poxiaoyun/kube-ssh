//go:build integration && stress

package integration

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
)

func TestStressConcurrentClients(t *testing.T) {
	f := NewFramework(t)
	user := f.Namespace + ".shell"
	clients := stressEnvInt("STRESS_CLIENTS", 100)
	iterations := stressEnvInt("STRESS_ITERATIONS", 10)
	rounds := stressEnvInt("STRESS_ROUNDS", 3)

	if _, err := f.SSHClientExec(user, cryptossh.Password("anonymous"), "true"); err != nil {
		t.Fatalf("warm-up exec: %v", err)
	}
	before := snapshotResources(t, f)

	operations := clients * iterations
	snapshots := make([]resourceSnapshot, 0, rounds)
	for round := 0; round < rounds; round++ {
		start := time.Now()
		errs := runConcurrentClients(f, user, clients, iterations)
		for _, err := range errs {
			t.Error(err)
		}
		elapsed := time.Since(start)
		t.Logf("round=%d clients=%d iterations=%d operations=%d duration=%s rate=%.1f ops/s",
			round+1, clients, iterations, operations, elapsed, float64(operations)/elapsed.Seconds())
		snapshots = append(snapshots, snapshotResources(t, f))
	}
	if len(snapshots) >= 2 {
		last := snapshots[len(snapshots)-1]
		previous := snapshots[len(snapshots)-2]
		steadyGrowth := last.gatewayRSS - previous.gatewayRSS
		if steadyGrowth > int64(32<<20) {
			t.Errorf("gateway RSS grew by %d B in the final round; check for a leak", steadyGrowth)
		}
		t.Logf("final-round gateway rss growth=%d B", steadyGrowth)
	}

	assertResourcesStable(t, f, before, "concurrent clients")
}

func runConcurrentClients(f *Framework, user string, clients, iterations int) []error {
	var wait sync.WaitGroup
	errs := make(chan error, clients)
	for i := 0; i < clients; i++ {
		wait.Add(1)
		go func(client int) {
			defer wait.Done()
			for j := 0; j < iterations; j++ {
				if err := stressExec(f, user); err != nil {
					errs <- fmt.Errorf("client %d iteration %d: %w", client, j, err)
					return
				}
			}
		}(i)
	}
	wait.Wait()
	close(errs)
	result := make([]error, 0, clients)
	for err := range errs {
		result = append(result, err)
	}
	return result
}

func TestStressLocalForwards(t *testing.T) {
	f := NewFramework(t)
	user := f.Namespace + ".shell.app"
	count := stressEnvInt("STRESS_LOCAL_FORWARDS", 10)

	before := snapshotResources(t, f)
	type forward struct {
		port int
		ssh  *BackgroundCommand
	}
	forwards := make([]forward, 0, count)
	for i := 0; i < count; i++ {
		port := freePort(t)
		ssh := f.StartSSH(user, "-N", "-o", "ExitOnForwardFailure=yes",
			"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:18080", port))
		forwards = append(forwards, forward{port: port, ssh: ssh})
		f.waitTCP("127.0.0.1", port, 10*time.Second)
	}
	for _, forward := range forwards {
		f.WaitHTTPBody(fmt.Sprintf("http://127.0.0.1:%d/", forward.port), "local-forward\n", 10*time.Second)
	}
	for _, forward := range forwards {
		forward.ssh.Stop()
	}

	assertResourcesStable(t, f, before, "local forwards")
}

func TestStressRemoteForwards(t *testing.T) {
	f := NewFramework(t)
	user := f.Namespace + ".shell.app"
	count := stressEnvInt("STRESS_REMOTE_FORWARDS", 5)
	local := f.StartLocalHTTPServer("remote-forward\n")

	before := snapshotResources(t, f)
	type forward struct {
		port int
		ssh  *BackgroundCommand
	}
	forwards := make([]forward, 0, count)
	for i := 0; i < count; i++ {
		port := freePort(t)
		ssh := f.StartSSH(user, "-N", "-o", "ExitOnForwardFailure=yes",
			"-R", fmt.Sprintf("127.0.0.1:%d:%s", port, local.Address))
		forwards = append(forwards, forward{port: port, ssh: ssh})
	}
	f.WaitHelperProcessCount(user, count, 30*time.Second)
	for _, forward := range forwards {
		result := f.SSH(user, fmt.Sprintf("wget -qO- http://127.0.0.1:%d/", forward.port))
		if result.Code != 0 || result.Stdout != "remote-forward\n" {
			t.Errorf("remote forward %d:\n%s", forward.port, result.Dump())
		}
	}
	for _, forward := range forwards {
		forward.ssh.Stop()
	}

	assertResourcesStable(t, f, before, "remote forwards")
}

func TestStressLocalForwardTraffic(t *testing.T) {
	f := NewFramework(t)
	ensureStressTraffic(t, f)
	user := f.Namespace + ".traffic.app"
	forwards := stressEnvInt("STRESS_LOCAL_FORWARDS", 20)
	connections := stressEnvInt("STRESS_FORWARD_CONNECTIONS", 8)
	payloadSize := stressEnvInt("STRESS_FORWARD_BYTES", 1<<20)

	before := snapshotResources(t, f)
	type forward struct {
		port int
		ssh  *BackgroundCommand
	}
	active := make([]forward, 0, forwards)
	for i := 0; i < forwards; i++ {
		localPort := freePort(t)
		targetPort := 18082 + i%20
		ssh := f.StartSSH(user, "-N", "-o", "ExitOnForwardFailure=yes",
			"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", localPort, targetPort))
		active = append(active, forward{port: localPort, ssh: ssh})
		f.waitTCP("127.0.0.1", localPort, 10*time.Second)
	}

	var wait sync.WaitGroup
	errs := make(chan error, forwards*connections)
	for _, forward := range active {
		for connection := 0; connection < connections; connection++ {
			wait.Add(1)
			go func(port, connection int) {
				defer wait.Done()
				if err := stressForwardEcho(port, payloadSize); err != nil {
					errs <- fmt.Errorf("forward %d connection %d: %w", port, connection, err)
				}
			}(forward.port, connection)
		}
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	t.Logf("local forward traffic: forwards=%d connections=%d bytes=%d", forwards, forwards*connections, forwards*connections*payloadSize)
	for _, forward := range active {
		forward.ssh.Stop()
	}

	assertResourcesStable(t, f, before, "local forward traffic")
}

func TestStressRemoteForwardTraffic(t *testing.T) {
	f := NewFramework(t)
	ensureStressTraffic(t, f)
	user := f.Namespace + ".traffic.app"
	forwards := stressEnvInt("STRESS_REMOTE_FORWARDS", 16)
	connections := stressEnvInt("STRESS_FORWARD_CONNECTIONS", 8)
	payloadSize := stressEnvInt("STRESS_FORWARD_BYTES", 1<<20)
	local := startStressEchoServer(t)

	before := snapshotResources(t, f)
	type forward struct {
		port int
		ssh  *BackgroundCommand
	}
	active := make([]forward, 0, forwards)
	for i := 0; i < forwards; i++ {
		remotePort := freePort(t)
		ssh := f.StartSSH(user, "-N", "-o", "ExitOnForwardFailure=yes",
			"-R", fmt.Sprintf("127.0.0.1:%d:%s", remotePort, local))
		active = append(active, forward{port: remotePort, ssh: ssh})
	}
	f.WaitHelperProcessCount(user, forwards, 30*time.Second)

	var wait sync.WaitGroup
	errs := make(chan error, forwards)
	for _, forward := range active {
		wait.Add(1)
		go func(port int) {
			defer wait.Done()
			command := fmt.Sprintf("for i in $(seq 1 %d); do head -c %d /dev/zero | nc 127.0.0.1 %d | wc -c; done",
				connections, payloadSize, port)
			result := f.SSH(user, command)
			fields := strings.Fields(result.Stdout)
			if result.Code != 0 || len(fields) != connections {
				errs <- fmt.Errorf("forward %d:\n%s", port, result.Dump())
				return
			}
			want := strconv.Itoa(payloadSize)
			for _, field := range fields {
				if field != want {
					errs <- fmt.Errorf("forward %d: byte count = %q, want %q", port, field, want)
					return
				}
			}
		}(forward.port)
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	t.Logf("remote forward traffic: forwards=%d connections=%d bytes=%d", forwards, forwards*connections, forwards*connections*payloadSize)
	for _, forward := range active {
		forward.ssh.Stop()
	}

	assertResourcesStable(t, f, before, "remote forward traffic")
}

func ensureStressTraffic(t *testing.T, f *Framework) {
	t.Helper()
	f.ApplyManifest(fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: traffic
  namespace: %[1]s
  labels:
    app: traffic
spec:
  containers:
  - name: app
    image: alpine:3.20
    command:
    - sh
    - -c
    - for port in $(seq 18082 18101); do nc -lk -p "$port" -e /bin/cat & done; sleep infinity
---
apiVersion: ssh.xiaoshiai.cn/v1
kind: Access
metadata:
  name: traffic
  namespace: %[1]s
spec:
  selector:
    app: traffic
`, f.Namespace))
	f.WaitPodReady("traffic", 2*time.Minute)
	f.WaitAccessReady("traffic", 30*time.Second)
}

func stressForwardEcho(port, size int) error {
	payload := bytes.Repeat([]byte{0x5a}, size)
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	received := make([]byte, size)
	if _, err := io.ReadFull(conn, received); err != nil {
		return err
	}
	if !bytes.Equal(received, payload) {
		return fmt.Errorf("payload mismatch")
	}
	return nil
}

func startStressEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

func stressExec(f *Framework, user string) error {
	config := &cryptossh.ClientConfig{
		User:            user,
		Auth:            []cryptossh.AuthMethod{cryptossh.Password("anonymous")},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	client, err := cryptossh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.GatewayPort)), config)
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	return session.Run("true")
}

type resourceSnapshot struct {
	gatewayRSS      int64
	gatewayFDs      int
	gatewayCPUTicks uint64
	testGoroutines  int
	testFDs         int
	testHeapAlloc   uint64
}

func snapshotResources(t *testing.T, f *Framework) resourceSnapshot {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("process resource checks require /proc")
	}
	rss, fds, cpu := readProcessResources(t, f.GatewayPID)
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	return resourceSnapshot{
		gatewayRSS:      rss,
		gatewayFDs:      fds,
		gatewayCPUTicks: cpu,
		testGoroutines:  runtime.NumGoroutine(),
		testFDs:         countFDs(t, "/proc/self/fd"),
		testHeapAlloc:   memory.HeapAlloc,
	}
}

func assertResourcesStable(t *testing.T, f *Framework, before resourceSnapshot, label string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var after resourceSnapshot
	for {
		after = snapshotResources(t, f)
		if after.gatewayFDs <= before.gatewayFDs+16 &&
			after.testGoroutines <= before.testGoroutines+16 &&
			after.testFDs <= before.testFDs+16 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	const (
		maxRSSGrowth       = int64(512 << 20)
		maxHeapGrowth      = uint64(32 << 20)
		maxFDGrowth        = 16
		maxGoroutineGrowth = 16
	)
	rssGrowth := after.gatewayRSS - before.gatewayRSS
	heapGrowth := int64(after.testHeapAlloc) - int64(before.testHeapAlloc)
	fdGrowth := after.gatewayFDs - before.gatewayFDs
	testFDGrowth := after.testFDs - before.testFDs
	goroutineGrowth := after.testGoroutines - before.testGoroutines
	cpuSeconds := float64(after.gatewayCPUTicks-before.gatewayCPUTicks) / 100
	t.Logf("%s: gateway rss %+d B, fds %+d, cpu %.3fs; test goroutines %+d, fds %+d, heap %+d B",
		label, rssGrowth, fdGrowth, cpuSeconds, goroutineGrowth, testFDGrowth, heapGrowth)

	if rssGrowth > maxRSSGrowth {
		t.Errorf("%s: gateway RSS grew by %d B, limit %d B", label, rssGrowth, maxRSSGrowth)
	}
	if heapGrowth > int64(maxHeapGrowth) {
		t.Errorf("%s: test heap grew by %d B, limit %d B", label, heapGrowth, maxHeapGrowth)
	}
	if fdGrowth > maxFDGrowth {
		t.Errorf("%s: gateway fds grew by %d, limit %d", label, fdGrowth, maxFDGrowth)
	}
	if testFDGrowth > maxFDGrowth {
		t.Errorf("%s: test fds grew by %d, limit %d", label, testFDGrowth, maxFDGrowth)
	}
	if goroutineGrowth > maxGoroutineGrowth {
		t.Errorf("%s: test goroutines grew by %d, limit %d", label, goroutineGrowth, maxGoroutineGrowth)
	}
}

func readProcessResources(t *testing.T, pid int) (int64, int, uint64) {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("read process status: %v", err)
	}
	var rss int64
	for _, line := range strings.Split(string(status), "\n") {
		value, ok := strings.CutPrefix(line, "VmRSS:")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 {
			break
		}
		rssKiB, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			t.Fatalf("parse VmRSS: %v", err)
		}
		rss = rssKiB << 10
		break
	}

	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read process stat: %v", err)
	}
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		t.Fatalf("parse process stat %q", stat)
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 13 {
		t.Fatalf("process stat fields = %d", len(fields))
	}
	userTicks, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		t.Fatalf("parse utime: %v", err)
	}
	systemTicks, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		t.Fatalf("parse stime: %v", err)
	}
	return rss, countFDs(t, fmt.Sprintf("/proc/%d/fd", pid)), userTicks + systemTicks
}

func countFDs(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return len(entries)
}

func stressEnvInt(name string, fallback int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return fallback
	}
	return parsed
}
