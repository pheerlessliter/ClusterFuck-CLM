package dnshost

import (
	"context"
	"net"
	"slices"
	"testing"
)

type fake struct {
	ns      map[string][]string
	aliases map[string]string
}

func (f fake) LookupNS(_ context.Context, name string) (out []*net.NS, err error) {
	if name == "broken.example." {
		return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
	}
	if f.ns[name] == nil {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	for _, h := range f.ns[name] {
		out = append(out, &net.NS{Host: h})
	}
	return out, nil
}

func (f fake) LookupCNAME(_ context.Context, name string) (string, error) {
	if to := f.aliases[name]; to != "" {
		return to, nil
	}
	return name, nil
}

func (f fake) PublicTXT(context.Context, []string, string) ([]string, error) { return nil, nil }

func TestFollow(t *testing.T) {
	r := fake{aliases: map[string]string{"a.example.": "B.example.", "b.example.": "c.example.", "x.example.": "y.example.", "y.example.": "x.example."}}
	if got, err := Follow(t.Context(), r, "a.example"); err != nil || got != "c.example" {
		t.Errorf("got %q: %v", got, err)
	}
	if got, err := Follow(t.Context(), r, "c.example"); err != nil || got != "c.example" {
		t.Errorf("got %q: %v", got, err)
	}
	if _, err := Follow(t.Context(), r, "x.example"); err == nil {
		t.Error("a circle has no end")
	}
}

func TestFind(t *testing.T) {
	r := fake{
		ns: map[string][]string{
			"shop.example.":     {"NS-1.awsdns-01.org.", "ns-2.awsdns-02.com."},
			"dev.shop.example.": {"dns1.p01.nsone.net."},
			"www.shop.example.": {"ns.of-the-target.example."},
			"shop.co.uk.":       {"dns1.p01.nsone.net."},
			"co.uk.":            {"ns.nic.uk."},
		},
		aliases: map[string]string{"www.shop.example.": "cdn.example."},
	}
	for domain, want := range map[string]Host{
		"shop.example":         {"shop.example", []string{"ns-1.awsdns-01.org", "ns-2.awsdns-02.com"}},
		"*.A.B.shop.example":   {"shop.example", []string{"ns-1.awsdns-01.org", "ns-2.awsdns-02.com"}},
		"api.dev.shop.example": {"dev.shop.example", []string{"dns1.p01.nsone.net"}},
		"www.shop.example":     {"shop.example", []string{"ns-1.awsdns-01.org", "ns-2.awsdns-02.com"}},
		"www.shop.co.uk":       {"shop.co.uk", []string{"dns1.p01.nsone.net"}},
		"gone.co.uk":           {}, // never the nameservers of co.uk
	} {
		got, err := Find(t.Context(), r, domain)
		if err != nil || got.Zone != want.Zone || !slices.Equal(got.Nameservers, want.Nameservers) {
			t.Errorf("%s: got %+v: %v", domain, got, err)
		}
	}
	for _, domain := range []string{"www.broken.example", "com"} {
		if _, err := Find(t.Context(), r, domain); err == nil {
			t.Errorf("%s: want an error", domain)
		}
	}
}

func TestWorks(t *testing.T) {
	if Works(t.Context(), fake{}) {
		t.Error("a resolver that finds nothing does not work")
	}
	if !Works(t.Context(), fake{ns: map[string][]string{"com.": {"a.gtld-servers.net."}}}) {
		t.Error("want it to work")
	}
}

func TestProvider(t *testing.T) {
	for want, ns := range map[string][]string{
		"Route 53":         {"ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk"},
		"NS1 and Route 53": {"ns-1.awsdns-01.org", "dns1.p01.nsone.net"},
		"MarkMonitor":      {"ns1.markmonitor.com", "ns2.markmonitor.com"},
		"dns-host.example": {"a.dns-host.example", "b.dns-host.example"},
		"":                 nil,
	} {
		if got := Provider(ns); got != want {
			t.Errorf("%v: got %q, want %q", ns, got, want)
		}
	}
}
