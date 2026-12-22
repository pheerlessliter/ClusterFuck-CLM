// Package scan finds out which certificates a hostname really serves.
package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

// ParseEndpoint accepts host, host:port or a pasted URL.
func ParseEndpoint(s string) (host string, port int, err error) {
	s = strings.TrimSpace(s)
	bad := fmt.Errorf("%q is not a hostname or host:port", s)
	rest := s
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", 0, bad
		}
		rest = u.Host
	}
	port = 443
	if ip, err := netip.ParseAddr(strings.Trim(rest, "[]")); err == nil {
		return ip.WithZone("").String(), port, nil
	}
	host = rest
	if h, p, err := net.SplitHostPort(rest); err == nil {
		host = h
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("%q has an invalid port", s)
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.WithZone("").String(), port, nil
	}
	host, err = idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || host == "" || len(host) > 253 || strings.ContainsAny(host, " /:@") {
		return "", 0, bad
	}
	return strings.ToLower(host), port, nil
}

type Scanner struct {
	// Roots are the CAs to trust. Nil means the system's.
	Roots *x509.CertPool
	// AllowLocal permits loopback and link-local addresses. It is off by
	// default because users choose what the server connects to.
	AllowLocal bool
	Timeout    time.Duration
}

type Result struct {
	// Certificates are the distinct leaf certificates served.
	Certificates []*x509.Certificate
	// Problem is what a browser would object to, or why the check failed.
	Problem string
	// Complete is false if part of the check was cut short, in which case a
	// missing certificate does not mean that it is gone.
	Complete bool
}

// Suites that can only be used with one kind of certificate. TLS 1.3 has no
// equivalent, so the per-type checks use TLS 1.2.
var (
	ecdsaSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	}
	rsaSuites = []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	}
)

// Check connects as a browser would, then again for each certificate type,
// because one hostname can serve an RSA and an ECDSA certificate.
func (s *Scanner) Check(ctx context.Context, host string, port int) Result {
	res := Result{Complete: true}
	chain, err := s.handshake(ctx, host, port, &tls.Config{MinVersion: tls.VersionTLS10})
	if len(chain) == 0 {
		return Result{Problem: describe(err)}
	}
	s.add(&res, host, chain)
	for _, suites := range [][]uint16{ecdsaSuites, rsaSuites} {
		chain, err := s.handshake(ctx, host, port, &tls.Config{
			MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: suites,
		})
		if len(chain) > 0 {
			s.add(&res, host, chain)
		} else if !refused(err) {
			res.Complete = false
		}
	}
	return res
}

func (s *Scanner) add(res *Result, host string, chain []*x509.Certificate) {
	for _, c := range res.Certificates {
		if c.Equal(chain[0]) {
			return
		}
	}
	res.Certificates = append(res.Certificates, chain[0])
	if res.Problem == "" {
		res.Problem = s.verify(host, chain)
	}
}

func (s *Scanner) verify(host string, chain []*x509.Certificate) string {
	leaf := chain[0]
	now := time.Now()
	if now.After(leaf.NotAfter) {
		return "The certificate has expired"
	}
	if now.Before(leaf.NotBefore) {
		return "The certificate is not valid yet"
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return "The certificate does not cover this hostname"
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: s.Roots, Intermediates: intermediates}); err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return "The issuer is not trusted, or an intermediate certificate is missing"
		}
		return "The certificate chain is not valid: " + err.Error()
	}
	return ""
}

func (s *Scanner) handshake(ctx context.Context, host string, port int, cfg *tls.Config) ([]*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	dialer := net.Dialer{Control: s.Control}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var chain []*x509.Certificate
	cfg.ServerName = host
	// Verification happens afterwards: a bad certificate must be recorded,
	// not just rejected. Nothing is sent over the connection.
	cfg.InsecureSkipVerify = true
	// Captured here so that servers which go on to demand a client
	// certificate still count.
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		chain = state.PeerCertificates
		return nil
	}
	err = tls.Client(conn, cfg).HandshakeContext(ctx)
	return chain, err
}

var errLocal = errors.New("local addresses are not allowed")

// Control is for net.Dialer. It runs after name resolution, so a hostname cannot be used to reach an
// address that would be refused directly.
func (s *Scanner) Control(_, address string, _ syscall.RawConn) error {
	if s.AllowLocal {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return errLocal
	}
	return nil
}

// refused reports whether the server answered and turned the handshake down,
// as opposed to the network failing.
func refused(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return true
	}
	// Some servers hang up instead of sending an alert.
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}

func describe(err error) string {
	var dns *net.DNSError
	var record tls.RecordHeaderError
	switch {
	case err == nil:
		return "The server sent no certificate"
	case errors.Is(err, errLocal):
		return "Local addresses are not allowed (set CLM_SCAN_ALLOW_LOCAL to permit them)"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "The hostname was not found in DNS"
	case errors.As(err, &dns):
		return "The DNS lookup failed"
	case errors.As(err, &record):
		return "The server does not speak TLS on this port"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "The connection was refused"
	case errors.Is(err, context.DeadlineExceeded):
		return "The connection timed out"
	case refused(err):
		return "The server refused the TLS handshake"
	}
	return "The connection failed: " + strings.ToValidUTF8(err.Error(), "?")
}
