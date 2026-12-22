package scan_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

func TestParseEndpoint(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port int
	}{
		"Example.com":                  {"example.com", 443},
		" example.com:8443 ":           {"example.com", 8443},
		"https://example.com/path?q=1": {"example.com", 443},
		"https://example.com:444/":     {"example.com", 444},
		"example.com.":                 {"example.com", 443},
		"bücher.example":               {"xn--bcher-kva.example", 443},
		"192.0.2.1:8443":               {"192.0.2.1", 8443},
		"[2001:db8::1]:8443":           {"2001:db8::1", 8443},
		"2001:db8::1":                  {"2001:db8::1", 443},
	} {
		host, port, err := scan.ParseEndpoint(in)
		if err != nil || host != want.host || port != want.port {
			t.Errorf("%q: got %q %d %v", in, host, port, err)
		}
	}
	for _, in := range []string{"", "a b", "example.com:0", "example.com:99999", "example.com:x", "user@example.com", "https://"} {
		if host, port, err := scan.ParseEndpoint(in); err == nil {
			t.Errorf("%q: want an error, got %q %d", in, host, port)
		}
	}
}

func serve(t *testing.T, cfg *tls.Config) int {
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestCheck(t *testing.T) {
	ca := testcert.NewCA(t)
	scanner := &scan.Scanner{Roots: ca.Pool(), AllowLocal: true, Timeout: 5 * time.Second}
	local := []string{"localhost"}
	good := ca.Issue(t, testcert.Options{Names: local})
	rsa := ca.Issue(t, testcert.Options{Names: local, RSA: true})

	for name, tc := range map[string]struct {
		cfg     *tls.Config
		count   int
		problem string
	}{
		"healthy":            {&tls.Config{Certificates: []tls.Certificate{good}}, 1, ""},
		"both key types":     {&tls.Config{Certificates: []tls.Certificate{good, rsa}}, 2, ""},
		"TLS 1.3 only":       {&tls.Config{Certificates: []tls.Certificate{good}, MinVersion: tls.VersionTLS13}, 1, ""},
		"client certificate": {&tls.Config{Certificates: []tls.Certificate{good}, ClientAuth: tls.RequireAnyClientCert}, 1, ""},
		"expired": {&tls.Config{Certificates: []tls.Certificate{ca.Issue(t, testcert.Options{
			Names: local, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})}}, 1, "expired"},
		"wrong name": {&tls.Config{Certificates: []tls.Certificate{ca.Issue(t, testcert.Options{Names: []string{"other.example"}})}}, 1, "does not cover"},
		"untrusted":  {&tls.Config{Certificates: []tls.Certificate{testcert.NewCA(t).Issue(t, testcert.Options{Names: local})}}, 1, "not trusted"},
	} {
		t.Run(name, func(t *testing.T) {
			res := scanner.Check(context.Background(), "localhost", serve(t, tc.cfg))
			if len(res.Certificates) != tc.count || !res.Complete {
				t.Errorf("got %d certificates, complete %v", len(res.Certificates), res.Complete)
			}
			if tc.problem == "" && res.Problem != "" || !strings.Contains(res.Problem, tc.problem) {
				t.Errorf("problem = %q, want %q", res.Problem, tc.problem)
			}
		})
	}
}

func TestCheckFailures(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	guarded := &scan.Scanner{Timeout: time.Second}
	if res := guarded.Check(context.Background(), "localhost", port); !strings.Contains(res.Problem, "Local addresses") {
		t.Errorf("local address: %q", res.Problem)
	}
	open := &scan.Scanner{Timeout: time.Second, AllowLocal: true}
	if res := open.Check(context.Background(), "localhost", port); !strings.Contains(res.Problem, "timed out") || res.Complete {
		t.Errorf("silent server: %q, complete %v", res.Problem, res.Complete)
	}
	l.Close()
	if res := open.Check(context.Background(), "localhost", port); !strings.Contains(res.Problem, "refused") {
		t.Errorf("closed port: %q", res.Problem)
	}
}

func TestFind(t *testing.T) {
	ca := testcert.NewCA(t)
	s := &scan.Scanner{Timeout: 500 * time.Millisecond, AllowLocal: true}
	noName := func(context.Context, netip.Addr) string { return "" }
	named := func(context.Context, netip.Addr) string { return "app.internal" }
	find := func(port int, lookUp func(context.Context, netip.Addr) string) int {
		found, _, _ := s.Find(context.Background(), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)), time.Second, lookUp)
		return len(found)
	}
	ecdsa, rsa := ca.Issue(t, testcert.Options{Names: []string{"a.internal"}}), ca.Issue(t, testcert.Options{Names: []string{"a.internal"}, RSA: true})
	both := serve(t, &tls.Config{Certificates: []tls.Certificate{ecdsa, rsa}})
	if n := find(both, noName); n != 2 {
		t.Errorf("both kinds: found %d", n)
	}
	strict := serve(t, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != "app.internal" {
			return nil, errors.New("unknown name")
		}
		return &ecdsa, nil
	}})
	if n := find(strict, noName); n != 0 {
		t.Errorf("without a name: found %d", n)
	}
	if n := find(strict, named); n != 1 {
		t.Errorf("with a name: found %d", n)
	}
	old := serve(t, &tls.Config{Certificates: []tls.Certificate{rsa}, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}})
	if n := find(old, noName); n != 1 {
		t.Errorf("old device: found %d", n)
	}

	// Something that is not TLS is left alone after one connection.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var connections atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			c.Write([]byte("SSH-2.0-test\r\n"))
			c.Close()
		}
	}()
	if n := find(l.Addr().(*net.TCPAddr).Port, named); n != 0 || connections.Load() != 1 {
		t.Errorf("not TLS: found %d after %d connections", n, connections.Load())
	}
}
