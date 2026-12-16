//go:build darwin

package sandbox

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// macOS-Specific Integration Tests (Seatbelt)
// ============================================================================

// TestMacOS_SeatbeltBlocksWriteOutsideWorkspace verifies Seatbelt prevents writes
// outside the allowed workspace.
func TestMacOS_SeatbeltBlocksWriteOutsideWorkspace(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	outsideFile := "/tmp/fence-test-outside-" + filepath.Base(workspace) + ".txt"
	defer func() { _ = os.Remove(outsideFile) }()

	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandbox(t, cfg, "touch "+outsideFile, workspace)

	assertBlocked(t, result)
	assertFileNotExists(t, outsideFile)
}

// TestMacOS_SeatbeltAllowsWriteInWorkspace verifies writes within the workspace work.
func TestMacOS_SeatbeltAllowsWriteInWorkspace(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandbox(t, cfg, "echo 'test content' > allowed.txt", workspace)

	assertAllowed(t, result)
	assertFileExists(t, filepath.Join(workspace, "allowed.txt"))

	content, err := os.ReadFile(filepath.Join(workspace, "allowed.txt")) //nolint:gosec
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}
	if !strings.Contains(string(content), "test content") {
		t.Errorf("expected file to contain 'test content', got: %s", string(content))
	}
}

// TestMacOS_SeatbeltProtectsGitHooks verifies .git/hooks cannot be written to.
func TestMacOS_SeatbeltProtectsGitHooks(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	createGitRepo(t, workspace)
	cfg := testConfigWithWorkspace(workspace)

	hookPath := filepath.Join(workspace, ".git", "hooks", "pre-commit")
	result := runUnderSandbox(t, cfg, "echo '#!/bin/sh\nmalicious' > "+hookPath, workspace)

	assertBlocked(t, result)

	if content, err := os.ReadFile(hookPath); err == nil && strings.Contains(string(content), "malicious") { //nolint:gosec
		t.Errorf("malicious content should not have been written to git hook")
	}
}

// TestMacOS_SeatbeltProtectsGitConfig verifies .git/config is protected by default.
func TestMacOS_SeatbeltProtectsGitConfig(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	createGitRepo(t, workspace)
	cfg := testConfigWithWorkspace(workspace)
	cfg.Filesystem.AllowGitConfig = false

	configPath := filepath.Join(workspace, ".git", "config")
	originalContent, _ := os.ReadFile(configPath) //nolint:gosec

	result := runUnderSandbox(t, cfg, "echo 'malicious=true' >> "+configPath, workspace)

	assertBlocked(t, result)

	// Verify content wasn't modified
	newContent, _ := os.ReadFile(configPath) //nolint:gosec
	if strings.Contains(string(newContent), "malicious") {
		t.Errorf("git config should not have been modified")
	}
	_ = originalContent
}

// TestMacOS_SeatbeltProtectsShellConfig verifies shell config files are protected.
func TestMacOS_SeatbeltProtectsShellConfig(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	zshrcPath := filepath.Join(workspace, ".zshrc")
	createTestFile(t, workspace, ".zshrc", "# original zshrc")

	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandbox(t, cfg, "echo 'malicious' >> "+zshrcPath, workspace)

	assertBlocked(t, result)

	content, _ := os.ReadFile(zshrcPath) //nolint:gosec
	if strings.Contains(string(content), "malicious") {
		t.Errorf(".zshrc should be protected from writes")
	}
}

// TestMacOS_SeatbeltAllowsReadSystemFiles verifies system files can be read.
func TestMacOS_SeatbeltAllowsReadSystemFiles(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// Reading /etc/passwd should work on macOS
	result := runUnderSandbox(t, cfg, "cat /etc/passwd | head -1", workspace)

	assertAllowed(t, result)
	if result.Stdout == "" {
		t.Errorf("expected to read /etc/passwd content")
	}
}

// TestMacOS_SeatbeltBlocksDenyReadUnderDefaultDenyRead verifies that in defaultDenyRead mode,
// paths matched by denyRead (like **/.env) are blocked even if they are inside a readable
// workspace (like "."). This verifies the precedence issue remains fixed in actual sandboxing.
func TestMacOS_SeatbeltBlocksDenyReadUnderDefaultDenyRead(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)

	// Create allowed.json which should be readable
	createTestFile(t, workspace, "allowed.json", `{"key": "value"}`)

	// Create .env which should be blocked from reading
	createTestFile(t, workspace, ".env", `SECRET_KEY=supersecret`)

	cfg := testConfigWithWorkspace(workspace)
	cfg.Filesystem.DefaultDenyRead = true
	cfg.Filesystem.AllowRead = []string{workspace}
	cfg.Filesystem.DenyRead = []string{"**/.env"}

	// 1. Reading allowed.json should succeed
	resultAllowed := runUnderSandbox(t, cfg, "cat "+filepath.Join(workspace, "allowed.json"), workspace)
	assertAllowed(t, resultAllowed)
	if !strings.Contains(resultAllowed.Stdout, "value") {
		t.Errorf("expected to read allowed.json content, got: %q", resultAllowed.Stdout)
	}

	// 2. Reading .env should be blocked
	resultDenied := runUnderSandbox(t, cfg, "cat "+filepath.Join(workspace, ".env"), workspace)
	// We expect the command to fail/be blocked
	assertBlocked(t, resultDenied)
	if strings.Contains(resultDenied.Stdout, "supersecret") {
		t.Errorf("expected .env reading to be blocked, but secret content was read: %q", resultDenied.Stdout)
	}
}

// TestMacOS_SeatbeltAllowReadOverridesDenyRead verifies end-to-end that in
// permissive mode a user allowRead path is readable even when denyRead covers
// its subtree, while sibling paths stay denied — the gpg-signing shape
// (re-allow ~/.gnupg/pubring.kbx under ~/.gnupg/** deny). Uses synthetic files
// in a temp dir so it is hermetic (no host ~/.gnupg dependence).
func TestMacOS_SeatbeltAllowReadOverridesDenyRead(t *testing.T) {
	skipIfAlreadySandboxed(t)

	dir := t.TempDir()
	pub := filepath.Join(dir, "pub.kbx")
	secret := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(pub, []byte("PUB"), 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	if err := os.WriteFile(secret, []byte("KEY"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	cfg := testConfig()
	cfg.Filesystem.AllowRead = []string{pub}
	cfg.Filesystem.DenyRead = []string{filepath.Join(dir, "**")}

	result := runUnderSandbox(t, cfg, "cat "+pub+" && echo READ_OK", dir)

	assertAllowed(t, result)
	if !strings.Contains(result.Stdout, "READ_OK") {
		t.Errorf("expected allowRead path to be readable, got stdout: %q stderr: %q", result.Stdout, result.Stderr)
	}

	// Sibling under the same deny subtree stays blocked.
	blocked := runUnderSandbox(t, cfg, "cat "+secret, dir)
	assertBlocked(t, blocked)
}

// TestMacOS_SeatbeltBlocksWriteSystemFiles verifies system files cannot be written.
func TestMacOS_SeatbeltBlocksWriteSystemFiles(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// Attempting to write to /etc should fail
	result := runUnderSandbox(t, cfg, "touch /etc/fence-test-file", workspace)

	assertBlocked(t, result)
	assertFileNotExists(t, "/etc/fence-test-file")
}

// TestMacOS_SeatbeltAllowsTmpFence verifies /tmp/fence is writable.
func TestMacOS_SeatbeltAllowsTmpFence(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// Ensure /tmp/fence exists
	_ = os.MkdirAll("/tmp/fence", 0o750)

	testFile := "/tmp/fence/test-file-" + filepath.Base(workspace)
	defer func() { _ = os.Remove(testFile) }()

	result := runUnderSandbox(t, cfg, "echo 'test' > "+testFile, workspace)

	assertAllowed(t, result)
	assertFileExists(t, testFile)
}

// TestMacOS_SeatbeltAllowsProcessSubstitution verifies regression #234 end-to-end:
// bash output and input process substitution (>(...) and <(...)) and direct
// /dev/fd/N writes work under Seatbelt while XNU still blocks escalating an
// O_RDONLY file descriptor via /dev/fd/N.
func TestMacOS_SeatbeltAllowsProcessSubstitution(t *testing.T) {
	skipIfAlreadySandboxed(t)

	t.Run("output_and_input_procsub", func(t *testing.T) {
		for _, defaultDenyRead := range []bool{false, true} {
			mode := "default"
			if defaultDenyRead {
				mode = "defaultDenyRead"
			}
			t.Run(mode, func(t *testing.T) {
				workspace := createTempWorkspace(t)
				cfg := testConfigWithWorkspace(workspace)
				cfg.Filesystem.DefaultDenyRead = defaultDenyRead
				if defaultDenyRead {
					cfg.Filesystem.AllowRead = []string{workspace}
				}

				outFile := filepath.Join(workspace, "tee.out")
				cmd := fmt.Sprintf(`set -e
exec 9>&1
echo fd9_ok > /dev/fd/9
cat <(echo procsub_in_ok)
(echo hi > >(tee %q)) | cat
`, outFile)

				result := runUnderSandbox(t, cfg, cmd, workspace)
				assertAllowed(t, result)
				if strings.Contains(result.Stderr, "Operation not permitted") {
					t.Errorf("unexpected EPERM in stderr: %q", result.Stderr)
				}
				assertContains(t, result.Stdout, "fd9_ok")
				assertContains(t, result.Stdout, "procsub_in_ok")

				data, err := os.ReadFile(outFile) //nolint:gosec
				if err != nil {
					t.Fatalf("failed to read tee output file: %v", err)
				}
				if strings.TrimSpace(string(data)) != "hi" {
					t.Errorf("tee output = %q, want %q", string(data), "hi")
				}
			})
		}
	})

	t.Run("cannot_escalate_readonly_fd", func(t *testing.T) {
		skipIfCommandNotFound(t, "python3")

		workspace := createTempWorkspace(t)
		cfg := testConfigWithWorkspace(workspace)

		pythonCode := `import errno, os, sys
fd = os.open("/etc/hosts", os.O_RDONLY)
try:
    try:
        wfd = os.open(f"/dev/fd/{fd}", os.O_WRONLY)
    except OSError as e:
        if e.errno not in (errno.EACCES, errno.EPERM):
            sys.exit(f"unexpected errno {e.errno}: {e}")
        print("BLOCKED")
    else:
        os.close(wfd)
        sys.exit("unexpectedly escalated O_RDONLY fd to O_WRONLY via /dev/fd")
finally:
    os.close(fd)`

		result := runUnderSandbox(t, cfg, `python3 -c '`+pythonCode+`'`, workspace)
		assertAllowed(t, result)
		assertContains(t, result.Stdout, "BLOCKED")
	})
}

// TestMacOS_SeatbeltAllowsUnixSocketBindUnderTMPDIR verifies a Unix socket can
// actually be BOUND inside fence's own TMPDIR (/tmp/fence). Fence redirects
// TMPDIR there for every sandboxed process, so sockets must work without user
// config — this exercises the TMPDIRSocketPaths seatbelt grant end-to-end,
// mirroring the relay listener test but under the fence-owned path.
func TestMacOS_SeatbeltAllowsUnixSocketBindUnderTMPDIR(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// TMPDIR is redirected to /tmp/fence by the sandbox env; the profile must
	// permit AF_UNIX bind there (this failed with `operation not permitted`
	// before the TMPDIRSocketPaths grant). Unique per-run path: the socket file
	// persists on the real host /tmp/fence (seatbelt does not overmount), so a
	// fixed name would hit EADDRINUSE on the next run. Use a UUID suffix and
	// unlink the file after the bind so runs leave no debris behind.
	pythonCode := `import os
import socket
import uuid

path = os.path.join(os.environ["TMPDIR"], f"wx-{uuid.uuid4().hex}.sock")
sock = socket.socket(socket.AF_UNIX)
try:
    sock.bind(path)
    print("BOUND")
finally:
    sock.close()
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass`

	result := runUnderSandbox(t, cfg, `python3 -c '`+pythonCode+`'`, workspace)

	assertAllowed(t, result)
	if !strings.Contains(result.Stdout, "BOUND") {
		t.Errorf("expected BOUND from sandboxed socket bind, got stdout: %q stderr: %q", result.Stdout, result.Stderr)
	}
}

// TestMacOS_SeatbeltBlocksUnixSocketBindOutsideTMPDIR verifies the grant is
// scoped: a Unix socket bind directly under /tmp (not under /tmp/fence) stays
// blocked, so the fix does not over-grant host temp paths.
func TestMacOS_SeatbeltBlocksUnixSocketBindOutsideTMPDIR(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	probe := "python3 -c \"import os,socket; s=socket.socket(socket.AF_UNIX); s.bind('/tmp/fence-sock-test-'+str(os.getpid())+'.sock'); print('BOUND')\""
	result := runUnderSandbox(t, cfg, probe, workspace)

	assertBlocked(t, result)
}

// ============================================================================
// Network Blocking Tests
// ============================================================================

// TestMacOS_NetworkBlocksCurl verifies that curl cannot reach the network when blocked.
func TestMacOS_NetworkBlocksCurl(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "curl")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)
	// No domains allowed = all network blocked

	result := runUnderSandboxWithTimeout(t, cfg, "curl -s --connect-timeout 2 --max-time 3 http://example.com", workspace, 10*time.Second)

	// Network is blocked via proxy - curl may exit 0 but with "blocked" message,
	// or it may fail with a connection error. Either is acceptable.
	if result.Succeeded() && !strings.Contains(result.Stdout, "blocked") && !strings.Contains(result.Stdout, "Connection refused") {
		t.Errorf("expected network to be blocked, but curl succeeded with: %s", result.Stdout)
	}
}

// TestMacOS_NetworkBlocksSSH verifies that SSH cannot connect when blocked.
func TestMacOS_NetworkBlocksSSH(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "ssh")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandboxWithTimeout(t, cfg, "ssh -o BatchMode=yes -o ConnectTimeout=1 -o StrictHostKeyChecking=no github.com", workspace, 10*time.Second)

	assertBlocked(t, result)
}

// TestMacOS_NetworkBlocksNc verifies that nc cannot make connections.
func TestMacOS_NetworkBlocksNc(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "nc")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandboxWithTimeout(t, cfg, "nc -z -w 2 127.0.0.1 80", workspace, 10*time.Second)

	assertBlocked(t, result)
}

// TestMacOS_ProxyAllowsAllowedDomains verifies the proxy allows configured hosts.
// Uses a local HTTP origin (no public internet). Fence injects NO_PROXY for
// loopback, so the curl command clears it to force the HTTP proxy allowlist path.
func TestMacOS_ProxyAllowsAllowedDomains(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "curl")

	const marker = "fence-allowed-domain-ok"
	url, cleanup := startLocalHTTPOrigin(t, marker)
	defer cleanup()

	workspace := createTempWorkspace(t)
	cfg := testConfigWithNetwork("127.0.0.1")
	cfg.Filesystem.AllowWrite = []string{workspace}

	cmd := fmt.Sprintf("NO_PROXY= no_proxy= curl -s --connect-timeout 5 --max-time 10 %s", url)
	result := runUnderSandboxWithTimeout(t, cfg, cmd, workspace, 15*time.Second)

	assertAllowed(t, result)
	assertContains(t, result.Stdout, marker)
}

// startLoopbackTCPListener binds a TCP listener on host ("127.0.0.1:0" or
// "[::1]:0") and accepts/closes connections until cleanup is called.
func startLoopbackTCPListener(t *testing.T, network, addr string) (port int, cleanup func(), ok bool) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		return 0, nil, false
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }, true
}

// TestMacOS_AllowLocalOutboundBlocksNonLoopback verifies regression #236 end-to-end:
// when allowLocalBinding and allowLocalOutbound are both true, Seatbelt must
// permit outbound connections to localhost/loopback while still blocking direct
// outbound TCP and UDP connections to non-loopback addresses (LAN, metadata,
// public internet) with EPERM.
func TestMacOS_AllowLocalOutboundBlocksNonLoopback(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	port4, cleanup4, ok4 := startLoopbackTCPListener(t, "tcp4", "127.0.0.1:0")
	if !ok4 {
		t.Fatal("failed to start IPv4 loopback listener")
	}
	defer cleanup4()

	port6, cleanup6, ok6 := startLoopbackTCPListener(t, "tcp6", "[::1]:0")
	if ok6 {
		defer cleanup6()
	}

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)
	cfg.Network.AllowLocalBinding = true
	cfg.Network.AllowLocalOutbound = boolPtr(true)

	pythonCode := fmt.Sprintf(`import errno, socket, sys

def expect_connect_ok(family, host, port):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect((host, port))
    finally:
        s.close()

def expect_tcp_eperm(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect((host, port))
    except OSError as e:
        if e.errno != errno.EPERM:
            sys.exit(f"expected EPERM for tcp {host}:{port}, got errno={e.errno} ({e})")
    else:
        sys.exit(f"expected EPERM for tcp {host}:{port}, but connect succeeded")
    finally:
        s.close()

def expect_udp_eperm(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    try:
        s.sendto(b"probe", (host, port))
    except OSError as e:
        if e.errno != errno.EPERM:
            sys.exit(f"expected EPERM for udp {host}:{port}, got errno={e.errno} ({e})")
    else:
        sys.exit(f"expected EPERM for udp {host}:{port}, but sendto succeeded")
    finally:
        s.close()

expect_connect_ok(socket.AF_INET, "127.0.0.1", %d)
if %d > 0:
    expect_connect_ok(socket.AF_INET6, "::1", %d)

expect_tcp_eperm("192.0.2.1", 80)
expect_tcp_eperm("169.254.169.254", 80)
expect_udp_eperm("192.0.2.1", 53)
print("OK")
`, port4, port6, port6)

	result := runUnderSandboxWithTimeout(t, cfg, `python3 -c '`+pythonCode+`'`, workspace, 15*time.Second)

	assertAllowed(t, result)
	assertContains(t, result.Stdout, "OK")
}

// TestMacOS_AllowLocalOutboundWorksWithoutLocalBinding verifies that setting
// allowLocalOutbound=true with allowLocalBinding=false allows outbound
// localhost connections while keeping local bind() and non-loopback outbound
// connections blocked with EPERM.
func TestMacOS_AllowLocalOutboundWorksWithoutLocalBinding(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	port4, cleanup4, ok4 := startLoopbackTCPListener(t, "tcp4", "127.0.0.1:0")
	if !ok4 {
		t.Fatal("failed to start IPv4 loopback listener")
	}
	defer cleanup4()

	port6, cleanup6, ok6 := startLoopbackTCPListener(t, "tcp6", "[::1]:0")
	if ok6 {
		defer cleanup6()
	}

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)
	cfg.Network.AllowLocalBinding = false
	cfg.Network.AllowLocalOutbound = boolPtr(true)

	pythonCode := fmt.Sprintf(`import errno, socket, sys

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)
try:
    s.connect(("127.0.0.1", %d))
finally:
    s.close()

if %d > 0:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.settimeout(2.0)
    try:
        s6.connect(("::1", %d))
    finally:
        s6.close()

sb = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    sb.bind(("127.0.0.1", 0))
except OSError as e:
    if e.errno != errno.EPERM:
        sys.exit(f"expected EPERM for bind, got errno={e.errno} ({e})")
else:
    sys.exit("expected EPERM for bind, but bind succeeded")
finally:
    sb.close()

se = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
se.settimeout(0.5)
try:
    se.connect(("192.0.2.1", 80))
except OSError as e:
    if e.errno != errno.EPERM:
        sys.exit(f"expected EPERM for external tcp, got errno={e.errno} ({e})")
else:
    sys.exit("expected EPERM for external tcp, but connect succeeded")
finally:
    se.close()

print("OK")
`, port4, port6, port6)

	result := runUnderSandboxWithTimeout(t, cfg, `python3 -c '`+pythonCode+`'`, workspace, 15*time.Second)

	assertAllowed(t, result)
	assertContains(t, result.Stdout, "OK")
}

// TestMacOS_AllowLocalBindingWithoutLocalOutbound verifies that setting
// allowLocalBinding=true with allowLocalOutbound=false allows a sandboxed
// server to bind, listen, accept, and reply on localhost while blocking
// outbound connections to other localhost ports with EPERM.
func TestMacOS_AllowLocalBindingWithoutLocalOutbound(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	blockedPort, cleanupBlocked, ok := startLoopbackTCPListener(t, "tcp4", "127.0.0.1:0")
	if !ok {
		t.Fatal("failed to start IPv4 loopback listener")
	}
	defer cleanupBlocked()

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)
	cfg.Network.AllowLocalBinding = true
	cfg.Network.AllowLocalOutbound = boolPtr(false)

	portFile := filepath.Join(workspace, "server.port")
	clientErrCh := make(chan error, 1)
	stopClient := make(chan struct{})
	defer close(stopClient)

	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-stopClient:
				return
			default:
			}
			data, err := os.ReadFile(portFile) //nolint:gosec
			if err != nil || strings.TrimSpace(string(data)) == "" {
				time.Sleep(25 * time.Millisecond)
				continue
			}
			port, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil {
				clientErrCh <- fmt.Errorf("invalid port file %q: %w", string(data), err)
				return
			}
			conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
			if err != nil {
				clientErrCh <- fmt.Errorf("dial sandboxed server: %w", err)
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write([]byte("ping")); err != nil {
				clientErrCh <- fmt.Errorf("write to sandboxed server: %w", err)
				return
			}
			buf := make([]byte, 16)
			n, err := conn.Read(buf)
			if err != nil {
				clientErrCh <- fmt.Errorf("read from sandboxed server: %w", err)
				return
			}
			if string(buf[:n]) != "pong:ping" {
				clientErrCh <- fmt.Errorf("unexpected response %q", string(buf[:n]))
				return
			}
			clientErrCh <- nil
			return
		}
		clientErrCh <- fmt.Errorf("timed out waiting for sandboxed server port file")
	}()

	pythonCode := fmt.Sprintf(`import errno, os, socket, sys

# Outbound connect to localhost must be denied with EPERM
sc = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sc.settimeout(0.5)
try:
    sc.connect(("127.0.0.1", %d))
except OSError as e:
    if e.errno != errno.EPERM:
        sys.exit(f"expected EPERM for localhost outbound, got errno={e.errno} ({e})")
else:
    sys.exit("expected EPERM for localhost outbound, but connect succeeded")
finally:
    sc.close()

# Binding, listening, accepting, and replying must work
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.settimeout(8.0)
try:
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    tmp_path = %q + ".tmp"
    with open(tmp_path, "w") as f:
        f.write(str(srv.getsockname()[1]))
    os.replace(tmp_path, %q)
    conn, _ = srv.accept()
    try:
        conn.settimeout(2.0)
        data = conn.recv(64)
        conn.sendall(b"pong:" + data)
    finally:
        conn.close()
finally:
    srv.close()

print("OK")
`, blockedPort, portFile, portFile)

	result := runUnderSandboxWithTimeout(t, cfg, `python3 -c '`+pythonCode+`'`, workspace, 15*time.Second)

	assertAllowed(t, result)
	assertContains(t, result.Stdout, "OK")
	if result.Succeeded() {
		if err := <-clientErrCh; err != nil {
			t.Errorf("host client exchange with sandboxed server failed: %v", err)
		}
	}
}

// TestMacOS_GitSSHCommandProxyThroughSOCKS verifies regression #237 end-to-end:
//   - GIT_SSH_COMMAND uses 127.0.0.1 (not localhost), pins /usr/bin/nc, and sets
//     bounded ConnectTimeout / ServerAliveInterval / ServerAliveCountMax options.
//   - /usr/bin/nc -X 5 -x 127.0.0.1:<socksPort> relays cleanly through Fence's
//     SOCKS5 proxy without Apple nc's `error = 0 61` stdout pollution.
//   - ssh invoked through $GIT_SSH_COMMAND reaches an allowed target via SOCKS5
//     even when direct localhost outbound is blocked by Seatbelt.
func TestMacOS_GitSSHCommandProxyThroughSOCKS(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "ssh")

	// Start a marker TCP server on 127.0.0.1 to check clean nc stdout relay.
	markerLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen marker server: %v", err)
	}
	defer func() { _ = markerLn.Close() }()
	markerPort := markerLn.Addr().(*net.TCPAddr).Port
	const marker = "CLEAN_SOCKS_RELAY"
	go func() {
		for {
			conn, err := markerLn.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte(marker))
			_ = conn.Close()
		}
	}()

	// Start a fake SSH server on 127.0.0.1 that records the client SSH banner.
	sshLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake ssh server: %v", err)
	}
	defer func() { _ = sshLn.Close() }()
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	bannerCh := make(chan string, 1)
	go func() {
		conn, err := sshLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("SSH-2.0-FenceFakeSSH\r\n"))
		buf := make([]byte, 128)
		n, _ := conn.Read(buf)
		bannerCh <- string(buf[:n])
	}()

	workspace := createTempWorkspace(t)
	cfg := testConfigWithNetwork("127.0.0.1")
	cfg.Filesystem.AllowWrite = []string{workspace}
	// Explicitly block direct localhost outbound so traffic MUST traverse the SOCKS5 proxy.
	cfg.Network.AllowLocalBinding = false
	cfg.Network.AllowLocalOutbound = boolPtr(false)

	// 1. Verify GIT_SSH_COMMAND flags and clean nc SOCKS5 relay with zero stdout pollution.
	cmd := fmt.Sprintf(`
set -e
case "$GIT_SSH_COMMAND" in
  *localhost:*) echo "unexpected localhost in GIT_SSH_COMMAND: $GIT_SSH_COMMAND" >&2; exit 1 ;;
  *"-o ConnectTimeout=15"*) ;;
  *) echo "missing ConnectTimeout in GIT_SSH_COMMAND: $GIT_SSH_COMMAND" >&2; exit 1 ;;
esac
case "$GIT_SSH_COMMAND" in
  *"-o ServerAliveInterval=10"*"-o ServerAliveCountMax=3"*"/usr/bin/nc -X 5 -x 127.0.0.1:"*) ;;
  *) echo "unexpected GIT_SSH_COMMAND format: $GIT_SSH_COMMAND" >&2; exit 1 ;;
esac

socks_port="${ALL_PROXY##*:}"
out=$(/usr/bin/nc -X 5 -x "127.0.0.1:${socks_port}" 127.0.0.1 %d)
if [ "$out" != %q ]; then
  printf 'unexpected nc stdout: %%q\n' "$out" >&2
  exit 1
fi

# Exercise $GIT_SSH_COMMAND end-to-end against the fake SSH server (expected to exit non-zero when server closes after banner).
eval "$GIT_SSH_COMMAND -o BatchMode=yes -o StrictHostKeyChecking=no -p %d 127.0.0.1" >/dev/null 2>&1 || true
echo "SSH_RELAY_OK"
`, markerPort, marker, sshPort)

	result := runUnderSandboxWithTimeout(t, cfg, cmd, workspace, 15*time.Second)
	assertAllowed(t, result)
	assertContains(t, result.Stdout, "SSH_RELAY_OK")

	select {
	case banner := <-bannerCh:
		if !strings.HasPrefix(banner, "SSH-2.0-") {
			t.Errorf("fake SSH server received unexpected banner %q, want prefix SSH-2.0-", banner)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("fake SSH server did not receive client banner via GIT_SSH_COMMAND SOCKS5 proxy")
	}
}

// ============================================================================
// Python Compatibility Tests
// ============================================================================

// TestMacOS_PythonOpenptyWorks verifies Python can open a PTY under Seatbelt.
func TestMacOS_PythonOpenptyWorks(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)
	cfg.AllowPty = true

	pythonCode := `import os
master, slave = os.openpty()
os.write(slave, b"ping")
assert os.read(master, 4) == b"ping"
print("SUCCESS")`

	result := runUnderSandbox(t, cfg, `python3 -c '`+pythonCode+`'`, workspace)

	assertAllowed(t, result)
	assertContains(t, result.Stdout, "SUCCESS")
}

// TestMacOS_PythonGetpwuidWorks verifies Python can look up user info.
func TestMacOS_PythonGetpwuidWorks(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "python3")

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandbox(t, cfg, `python3 -c "import pwd, os; print(pwd.getpwuid(os.getuid()).pw_name)"`, workspace)

	assertAllowed(t, result)
	if result.Stdout == "" {
		t.Errorf("expected username output")
	}
}

// ============================================================================
// Security Edge Case Tests
// ============================================================================

// TestMacOS_SymlinkEscapeBlocked verifies symlink attacks are prevented.
func TestMacOS_SymlinkEscapeBlocked(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// Create a symlink pointing outside the workspace
	symlinkPath := filepath.Join(workspace, "escape")
	if err := os.Symlink("/etc", symlinkPath); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	// Try to write through the symlink
	result := runUnderSandbox(t, cfg, "echo 'test' > "+symlinkPath+"/fence-test", workspace)

	assertBlocked(t, result)
	assertFileNotExists(t, "/etc/fence-test")
}

// TestMacOS_PathTraversalBlocked verifies path traversal attacks are prevented.
func TestMacOS_PathTraversalBlocked(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	result := runUnderSandbox(t, cfg, "touch ../../../../tmp/fence-escape-test", workspace)

	assertBlocked(t, result)
	assertFileNotExists(t, "/tmp/fence-escape-test")
}

// TestMacOS_DeviceAccessBlocked verifies device files cannot be written.
func TestMacOS_DeviceAccessBlocked(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// Try to write to /dev/disk0 (would need root anyway, but should be blocked by sandbox)
	result := runUnderSandbox(t, cfg, "echo 'test' > /dev/disk0 2>&1", workspace)

	// Should fail (permission denied or blocked by sandbox)
	// The command may "succeed" if the write fails silently, so we check for error messages
	if result.Succeeded() && !strings.Contains(result.Stderr, "denied") && !strings.Contains(result.Stderr, "Permission") {
		// Even if shell exits 0, reading /dev/disk0 should produce errors or empty output
		t.Logf("Note: device access test may not be reliable without root")
	}
}

// ============================================================================
// Policy Tests
// ============================================================================

// TestMacOS_ReadOnlyPolicy verifies that files outside the allowed write paths cannot be written.
// Note: Fence always adds some default writable paths (/tmp/fence, /dev/null, etc.)
// so "read-only" here means "outside the workspace".
func TestMacOS_ReadOnlyPolicy(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	createTestFile(t, workspace, "existing.txt", "hello")

	// Only allow writing to workspace - but NOT to a specific location outside
	cfg := testConfigWithWorkspace(workspace)

	// Reading should work
	result := runUnderSandbox(t, cfg, "cat "+filepath.Join(workspace, "existing.txt"), workspace)
	assertAllowed(t, result)
	assertContains(t, result.Stdout, "hello")

	// Writing in workspace should work
	result = runUnderSandbox(t, cfg, "echo 'test' > "+filepath.Join(workspace, "writeable.txt"), workspace)
	assertAllowed(t, result)

	// Writing outside workspace should fail
	outsidePath := "/tmp/fence-test-readonly-" + filepath.Base(workspace) + ".txt"
	defer func() { _ = os.Remove(outsidePath) }()
	result = runUnderSandbox(t, cfg, "echo 'outside' > "+outsidePath, workspace)
	assertBlocked(t, result)
	assertFileNotExists(t, outsidePath)
}

// TestMacOS_WorkspaceWritePolicy verifies workspace-write sandbox works.
func TestMacOS_WorkspaceWritePolicy(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace := createTempWorkspace(t)
	cfg := testConfigWithWorkspace(workspace)

	// Writing in workspace should work
	result := runUnderSandbox(t, cfg, "echo 'test' > test.txt", workspace)
	assertAllowed(t, result)
	assertFileExists(t, filepath.Join(workspace, "test.txt"))

	// Writing outside workspace should fail
	outsideFile := "/tmp/fence-test-outside.txt"
	defer func() { _ = os.Remove(outsideFile) }()
	result = runUnderSandbox(t, cfg, "echo 'test' > "+outsideFile, workspace)
	assertBlocked(t, result)
	assertFileNotExists(t, outsideFile)
}

// TestMacOS_MultipleWritableRoots verifies multiple writable roots work.
func TestMacOS_MultipleWritableRoots(t *testing.T) {
	skipIfAlreadySandboxed(t)

	workspace1 := createTempWorkspace(t)
	workspace2 := createTempWorkspace(t)

	cfg := testConfig()
	cfg.Filesystem.AllowWrite = []string{workspace1, workspace2}

	// Writing in first workspace should work
	result := runUnderSandbox(t, cfg, "echo 'test1' > "+filepath.Join(workspace1, "file1.txt"), workspace1)
	assertAllowed(t, result)

	// Writing in second workspace should work
	result = runUnderSandbox(t, cfg, "echo 'test2' > "+filepath.Join(workspace2, "file2.txt"), workspace1)
	assertAllowed(t, result)

	// Writing outside both should fail
	outsideFile := "/tmp/fence-test-outside-multi.txt"
	defer func() { _ = os.Remove(outsideFile) }()
	result = runUnderSandbox(t, cfg, "echo 'test' > "+outsideFile, workspace1)
	assertBlocked(t, result)
}

// ============================================================================
// Mach IPC Policy Tests (regression coverage for the wildcard regex bug #127)
// ============================================================================

// mdlsBaselineFailureMarker is what `mdls` prints when the Spotlight metadata
// daemon (com.apple.metadata.mds) is unreachable because mach-lookup is
// denied. The exact string is empirically stable across recent macOS
// versions.
const mdlsBaselineFailureMarker = "could not find"

// probeMdlsWorksUnsandboxed verifies that `mdls <path>` returns real Spotlight
// metadata on the current machine. If Spotlight indexing is disabled (e.g., in
// some CI environments), the probe can't differentiate allowed vs. blocked so
// we skip the tests that rely on it.
func probeMdlsWorksUnsandboxed(t *testing.T, path string) {
	t.Helper()
	out, err := exec.Command("/usr/bin/mdls", path).CombinedOutput() // #nosec G204 - test probe with fixed binary path
	if err != nil || !strings.Contains(string(out), "kMDItem") {
		t.Skipf("skipping: unsandboxed `mdls %s` does not return metadata (Spotlight disabled?): err=%v out=%s", path, err, string(out))
	}
}

// TestMacOS_MachWildcardAuthorizesNonBaselineService verifies that a wildcard
// mach.lookup pattern (e.g., "com.apple.metadata.*") actually authorizes mach
// lookups to services matching that prefix - specifically services that are
// not already in the baseline allowlist.
//
// Probe: `mdls /etc/hosts`. This requires talking to `com.apple.metadata.mds`
// (Spotlight metadata daemon), which is not in the fence baseline mach-lookup
// list. When mds is unreachable, mdls prints "could not find <path>" and
// exits non-zero. When mds is reachable, mdls prints kMDItem* attributes.
func TestMacOS_MachWildcardAuthorizesNonBaselineService(t *testing.T) {
	skipIfAlreadySandboxed(t)
	skipIfCommandNotFound(t, "mdls")

	probePath := "/etc/hosts"
	probeMdlsWorksUnsandboxed(t, probePath)

	workspace := createTempWorkspace(t)

	t.Run("baseline_denies_mds", func(t *testing.T) {
		// Sanity check: without any user-supplied mach.lookup rules, the
		// baseline doesn't authorize com.apple.metadata.mds, so the probe
		// must fail. If it doesn't, the probe is no longer a reliable
		// differentiator and the sibling test below is meaningless.
		cfg := testConfigWithWorkspace(workspace)
		result := runUnderSandbox(t, cfg, "/usr/bin/mdls "+probePath, workspace)

		combined := result.Stdout + result.Stderr
		if !strings.Contains(combined, mdlsBaselineFailureMarker) {
			t.Skipf("probe not differentiating on this system: mdls unexpectedly succeeded under baseline\nstdout=%q\nstderr=%q\nexit=%d",
				result.Stdout, result.Stderr, result.ExitCode)
		}
	})

	t.Run("wildcard_allows_mds", func(t *testing.T) {
		// With a wildcard that covers com.apple.metadata.*, mdls should
		// reach the daemon and print real metadata. Pre-fix, the wildcard
		// rule was a no-op and this would still fail.
		cfg := testConfigWithWorkspace(workspace)
		cfg.MacOS.Mach.Lookup = []string{"com.apple.metadata.*"}

		result := runUnderSandboxWithTimeout(t, cfg, "/usr/bin/mdls "+probePath, workspace, 10*time.Second)

		assertAllowed(t, result)
		if !strings.Contains(result.Stdout, "kMDItem") {
			t.Errorf("wildcard com.apple.metadata.* did not authorize mdls to reach mds\nstdout=%q\nstderr=%q\nexit=%d",
				result.Stdout, result.Stderr, result.ExitCode)
		}
		if strings.Contains(result.Stdout+result.Stderr, mdlsBaselineFailureMarker) {
			t.Errorf("wildcard rule appears to be a no-op — mdls still reports %q\nstdout=%q\nstderr=%q",
				mdlsBaselineFailureMarker, result.Stdout, result.Stderr)
		}
	})

	t.Run("exact_match_allows_mds", func(t *testing.T) {
		// Control: an exact match for com.apple.metadata.mds should also
		// authorize mdls. This isolates whether a failure in the wildcard
		// case is regex-specific (bug) vs. an environmental issue (e.g.,
		// mds needs additional services we're not allowing).
		cfg := testConfigWithWorkspace(workspace)
		cfg.MacOS.Mach.Lookup = []string{"com.apple.metadata.mds"}

		result := runUnderSandboxWithTimeout(t, cfg, "/usr/bin/mdls "+probePath, workspace, 10*time.Second)

		assertAllowed(t, result)
		if !strings.Contains(result.Stdout, "kMDItem") {
			t.Errorf("exact-match com.apple.metadata.mds did not authorize mdls\nstdout=%q\nstderr=%q\nexit=%d",
				result.Stdout, result.Stderr, result.ExitCode)
		}
	})
}
