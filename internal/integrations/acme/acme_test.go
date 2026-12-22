package acme

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testacme"
)

// open connects as the application does, with an account key of its own.
func open(t *testing.T, s *testacme.Server, more map[string]string) (any, error) {
	t.Helper()
	k := Kind(nil, s.Roots)
	in := map[string]string{"ca": custom, "directory": s.Directory, "terms": agreed, "issuing": "on"}
	maps.Copy(in, more)
	settings, secrets, err := k.Split(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if secrets["account_key"] == "" || settings["account_key"] != "" {
		t.Fatal("the account key must be made, and kept secret")
	}
	if _, again, err := k.Split(in, secrets); err != nil || again["account_key"] != secrets["account_key"] {
		t.Fatal("the account key must stay the same", err)
	}
	maps.Copy(settings, secrets)
	return k.Connect(settings)
}

func order(t *testing.T, ca issuer, profile string, names ...string) (id, csr string) {
	t.Helper()
	r, _, err := certs.NewRequest(names, certs.KeyTypes[0])
	if err != nil {
		t.Fatal(err)
	}
	p, err := ca.Request(t.Context(), integrations.Order{Names: names, Profile: profile, CSR: r.PEM})
	if err != nil || p.State != integrations.ProgressWaiting || p.ExternalID == "" {
		t.Fatalf("got %+v: %v", p, err)
	}
	return p.ExternalID, r.PEM
}

func until(t *testing.T, ca issuer, id string, state integrations.ProgressState) (p integrations.Progress) {
	t.Helper()
	var err error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p, err = ca.Progress(t.Context(), id); err == nil && p.State == state {
			return p
		}
	}
	t.Fatalf("never %s: %+v: %v", state, p, err)
	return p
}

func TestIssuing(t *testing.T) {
	d := testacme.NewDNS(t)
	s := testacme.NewServer(t, d, true)
	c, err := open(t, s, map[string]string{"eab_id": testacme.EABID, "eab_key": testacme.EABKey})
	if err != nil {
		t.Fatal(err)
	}
	ca := c.(issuer)
	if err := ca.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	profiles, err := ca.Profiles(t.Context())
	if err != nil || len(profiles) != 2 || profiles[0].ID != "classic" {
		t.Fatalf("got %+v: %v", profiles, err)
	}

	// The wildcard and the domain itself share one record with two values.
	id, csr := order(t, ca, "shortlived", "shop.example", "*.shop.example", "www.shop.example")
	p := until(t, ca, id, integrations.ProgressWaiting)
	var names []string
	for _, r := range p.Records {
		names = append(names, r.Name)
		d.Set("TXT", r.Name, append(d.Get("TXT", r.Name), r.Value)...)
	}
	slices.Sort(names)
	if strings.Join(names, " ") != "_acme-challenge.shop.example _acme-challenge.shop.example _acme-challenge.www.shop.example" {
		t.Fatalf("got %v", names)
	}
	for range 2 { // repeating it is harmless
		if err := ca.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	if p := until(t, ca, id, integrations.ProgressProven); len(p.Records) != 0 {
		t.Errorf("got %+v", p)
	}
	p, err = ca.Complete(t.Context(), id, csr)
	if err != nil {
		t.Fatal(err)
	}
	p = until(t, ca, id, integrations.ProgressIssued)
	block, rest := pem.Decode([]byte(p.PEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(leaf.DNSNames) != 3 || time.Until(leaf.NotAfter) > 7*24*time.Hour || !strings.Contains(string(rest), "BEGIN CERTIFICATE") || p.CertificateID == "" {
		t.Errorf("got %v until %v, id %q: %v", leaf.DNSNames, leaf.NotAfter, p.CertificateID, err)
	}
	// Asking again must not make another one.
	if again, err := ca.Complete(t.Context(), id, csr); err != nil || again.State == integrations.ProgressFailed {
		t.Errorf("got %+v: %v", again, err)
	}
}

func TestRefusals(t *testing.T) {
	d := testacme.NewDNS(t)
	s := testacme.NewServer(t, d, false)
	c, err := open(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	ca := c.(issuer)

	id, _ := order(t, ca, "", "wrong.example")
	d.Set("TXT", "_acme-challenge.wrong.example", "something else")
	if err := ca.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if p := until(t, ca, id, integrations.ProgressFailed); !strings.HasPrefix(p.Detail, "The CA could not confirm that the domain is yours. wrong.example: the CA answered: ") {
		t.Errorf("got %q", p.Detail)
	}
	if p, err := ca.Progress(t.Context(), s.Directory+"/no-such-order"); err != nil || p.State != integrations.ProgressFailed {
		t.Errorf("got %+v: %v", p, err)
	}

	ip, _, _ := certs.NewRequest([]string{"192.0.2.1"}, certs.KeyTypes[0])
	ok, _, _ := certs.NewRequest([]string{"a.example"}, certs.KeyTypes[0])
	for want, o := range map[string]integrations.Order{
		"is an IP address": {CSR: ip.PEM},
		"gone":             {CSR: ok.PEM, Profile: "gone"},
	} {
		if _, err := ca.Request(t.Context(), o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}

	strict := testacme.NewServer(t, d, true)
	c, _ = open(t, strict, nil)
	if err := c.(integrations.Checker).Check(t.Context()); err == nil || !strings.HasPrefix(err.Error(), "the CA answered: ") {
		t.Errorf("without its external key: %v", err)
	}
}

func TestSettings(t *testing.T) {
	d := testacme.NewDNS(t)
	s := testacme.NewServer(t, d, false)
	for want, more := range map[string]map[string]string{
		"agree to":              {"terms": ""},
		"starts with https":     {"directory": "http://ca.example/directory"},
		"leave the directory":   {"ca": production},
		"external account key ": {"eab_id": "x", "eab_key": "not base64!"},
	} {
		if _, err := open(t, s, more); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	// While requests are off, it makes no account and cannot issue.
	c, err := open(t, s, map[string]string{"issuing": "off", "terms": ""})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(integrations.Issuer); ok {
		t.Error("it can issue")
	}
	if err := c.(integrations.Checker).Check(context.Background()); err != nil {
		t.Error(err)
	}
	if _, err := c.(client).acme.GetReg(t.Context(), ""); err == nil {
		t.Error("it made an account")
	}
	if _, _, err := Kind(nil, nil).Split(map[string]string{"account_key": "mine"}, nil); err == nil {
		t.Error("the account key cannot be chosen")
	}
}
