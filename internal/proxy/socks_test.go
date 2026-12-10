package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

func TestFenceRuleSetAllow(t *testing.T) {
	tests := []struct {
		name    string
		fqdn    string
		ip      net.IP
		port    int
		allowed bool
	}{
		{
			name:    "allow by FQDN",
			fqdn:    "allowed.com",
			port:    443,
			allowed: true,
		},
		{
			name:    "deny by FQDN",
			fqdn:    "blocked.com",
			port:    443,
			allowed: false,
		},
		{
			name:    "fallback to IP when FQDN empty",
			fqdn:    "",
			ip:      net.ParseIP("1.2.3.4"),
			port:    80,
			allowed: false,
		},
		{
			name:    "allow with IP fallback",
			fqdn:    "",
			ip:      net.ParseIP("127.0.0.1"),
			port:    8080,
			allowed: true,
		},
	}

	filter := func(host string, port int) bool {
		return host == "allowed.com" || host == "127.0.0.1"
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := &fenceRuleSet{filter: filter, debug: false, monitor: false}
			req := &socks5.Request{
				DestAddr: &statute.AddrSpec{
					FQDN: tt.fqdn,
					IP:   tt.ip,
					Port: tt.port,
				},
			}

			_, allowed := rs.Allow(context.Background(), req)
			if allowed != tt.allowed {
				t.Errorf("Allow() = %v, want %v", allowed, tt.allowed)
			}
		})
	}
}

func TestNewSOCKSProxy(t *testing.T) {
	filter := func(host string, port int) bool { return true }

	tests := []struct {
		name    string
		debug   bool
		monitor bool
	}{
		{"default", false, false},
		{"debug mode", true, false},
		{"monitor mode", false, true},
		{"both modes", true, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy := NewSOCKSProxy(filter, tt.debug, tt.monitor)
			if proxy == nil {
				t.Fatal("NewSOCKSProxy() returned nil")
			}
			if proxy.debug != tt.debug {
				t.Errorf("debug = %v, want %v", proxy.debug, tt.debug)
			}
			if proxy.monitor != tt.monitor {
				t.Errorf("monitor = %v, want %v", proxy.monitor, tt.monitor)
			}
		})
	}
}

func TestSOCKSProxyStartStop(t *testing.T) {
	skipIfCannotBind(t)
	filter := func(host string, port int) bool { return true }
	proxy := NewSOCKSProxy(filter, false, false)

	port, err := proxy.Start()
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	if port <= 0 {
		t.Errorf("Start() returned invalid port: %d", port)
	}

	if proxy.Port() != port {
		t.Errorf("Port() = %d, want %d", proxy.Port(), port)
	}

	if err := proxy.Stop(); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestSOCKSProxyPortBeforeStart(t *testing.T) {
	filter := func(host string, port int) bool { return true }
	proxy := NewSOCKSProxy(filter, false, false)

	if proxy.Port() != 0 {
		t.Errorf("Port() before Start() = %d, want 0", proxy.Port())
	}
}

func TestSOCKSProxyUpstreamDialerDefaults(t *testing.T) {
	p := NewSOCKSProxy(func(string, int) bool { return true }, false, false)
	d := p.upstreamDialer()
	if d.Timeout != defaultSOCKSDialTimeout {
		t.Errorf("upstreamDialer().Timeout = %v, want %v", d.Timeout, defaultSOCKSDialTimeout)
	}
	if d.KeepAlive != defaultSOCKSKeepAlive {
		t.Errorf("upstreamDialer().KeepAlive = %v, want %v", d.KeepAlive, defaultSOCKSKeepAlive)
	}
}

func TestSOCKSProxyConnectAllowAndDeny(t *testing.T) {
	skipIfCannotBind(t)

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer func() { _ = targetLn.Close() }()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := targetLn.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("socks-ok"))
			_ = conn.Close()
		}
	}()

	allowedProxy := NewSOCKSProxy(func(host string, port int) bool {
		return host == "127.0.0.1" && port == targetPort
	}, false, false)
	proxyPort, err := allowedProxy.Start()
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() { _ = allowedProxy.Stop() }()

	socksConnect := func(destPort int) (byte, []byte) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		greetResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, greetResp); err != nil {
			t.Fatalf("read greeting: %v", err)
		}
		if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
			t.Fatalf("unexpected greeting response: %v", greetResp)
		}

		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(req[8:10], uint16(destPort)) //nolint:gosec // valid ephemeral port
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("write connect: %v", err)
		}
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			t.Fatalf("read reply header: %v", err)
		}
		// Drain BND.ADDR + BND.PORT for IPv4 reply (4 + 2 bytes)
		if hdr[3] == 0x01 {
			bnd := make([]byte, 6)
			if _, err := io.ReadFull(conn, bnd); err != nil {
				t.Fatalf("read reply bind addr: %v", err)
			}
		}
		if hdr[1] != 0x00 {
			return hdr[1], nil
		}
		data, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read relayed payload: %v", err)
		}
		return hdr[1], data
	}

	if rep, data := socksConnect(targetPort); rep != 0x00 || string(data) != "socks-ok" {
		t.Errorf("allowed SOCKS5 CONNECT = (rep=%#x, data=%q), want (0x00, %q)", rep, string(data), "socks-ok")
	}

	// Port not allowed by filter must be rejected with ruleset denial (0x02).
	if rep, _ := socksConnect(targetPort + 1); rep != 0x02 {
		t.Errorf("denied SOCKS5 CONNECT rep = %#x, want 0x02", rep)
	}
}
