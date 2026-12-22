// Package testacme runs Pebble, the small ACME server that Let's Encrypt makes
// for testing clients, along with a DNS server that it believes.
package testacme

import (
	"context"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/miekg/dns"
)

// DNS is a server for the whole (small) world.
type DNS struct {
	Address string

	mu      sync.Mutex
	records map[string][]string // by type and name, such as "TXT www.example"
}

func NewDNS(t *testing.T) *DNS {
	// Pebble asks over TCP.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &DNS{Address: l.Addr().String(), records: map[string][]string{}}
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(d.answer)}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return d
}

func (d *DNS) Set(kind, name string, values ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.records[kind+" "+name] = values
}

func (d *DNS) Get(kind, name string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.records[kind+" "+name])
}

func (d *DNS) answer(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg).SetReply(q)
	kind := dns.TypeToString[q.Question[0].Qtype]
	add := func(kind, name, value string) {
		if kind == "TXT" {
			value = `"` + value + `"`
		}
		if rr, err := dns.NewRR(name + ". 1 IN " + kind + " " + value); err == nil {
			m.Answer = append(m.Answer, rr)
		}
	}
	name := strings.ToLower(strings.TrimSuffix(q.Question[0].Name, "."))
	if alias := d.Get("CNAME", name); len(alias) > 0 {
		add("CNAME", name, alias[0]+".")
		name = alias[0]
	}
	found := d.Get(kind, name)
	for _, v := range found {
		add(kind, name, v)
	}
	if len(found) == 0 { // also for an alias that points to nothing yet
		m.Rcode = dns.RcodeNameError
	}
	w.WriteMsg(m)
}

func (d *DNS) Resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", d.Address)
	}}
}

// Server is a CA. An account needs the external key EABID and EABKey if
// that is asked for.
type Server struct {
	Directory string
	Roots     *x509.CertPool // for the connection
}

const EABID, EABKey = "kid-1", "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"

func NewServer(t *testing.T, d *DNS, needsEAB bool) *Server {
	// Pebble waits a few seconds for each check otherwise.
	os.Setenv("PEBBLE_VA_NOSLEEP", "1")
	logger := log.New(io.Discard, "", 0)
	store := db.NewMemoryStore()
	if err := store.AddExternalAccountKeyByID(EABID, EABKey); err != nil {
		t.Fatal(err)
	}
	profiles := map[string]ca.Profile{
		"classic":    {Description: "The usual one", ValidityPeriod: 64 * 24 * 3600},
		"shortlived": {Description: "For six days", ValidityPeriod: 6 * 24 * 3600},
	}
	front := wfe.New(logger, store, va.New(logger, 5002, 5001, false, d.Address, store),
		ca.New(logger, store, "", "ecdsa", 0, 1, profiles), []string{"pebble.example"}, false, needsEAB, 0, 0)
	srv := httptest.NewTLSServer(front.Handler())
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return &Server{Directory: srv.URL + wfe.DirectoryPath, Roots: roots}
}
