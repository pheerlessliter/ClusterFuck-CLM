package api_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/dnshost"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/acme"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testacme"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

// dnsHost hosts zones in the DNS server of a test.
type dnsHost struct{ dns *testacme.DNS }

func (h dnsHost) Zones(context.Context) ([]integrations.Zone, error) {
	return []integrations.Zone{
		{ExternalID: "1", Name: "shop.example.com", Place: "old account", Nameservers: []string{"ns1.unused.example"}},
		{ExternalID: "2", Name: "shop.example.com", Place: "web account", Nameservers: []string{"ns1.host.example"}},
		{ExternalID: "3", Name: "proofs.example.net", Nameservers: []string{"ns1.host.example"}},
	}, nil
}

type dnsWriter struct{ dnsHost }

func (h dnsWriter) AddTXT(_ context.Context, z integrations.Zone, name, value string) error {
	if z.ExternalID == "1" || !strings.HasSuffix(name, "."+z.Name) {
		return errors.New("the wrong zone")
	}
	h.dns.Set("TXT", name, append(h.dns.Get("TXT", name), value)...)
	return nil
}

func (h dnsWriter) RemoveTXT(_ context.Context, z integrations.Zone, name, value string) error {
	if z.ExternalID == "1" {
		return errors.New("the wrong zone")
	}
	h.dns.Set("TXT", name, slices.DeleteFunc(h.dns.Get("TXT", name), func(v string) bool { return v == value })...)
	return nil
}

func TestACME(t *testing.T) {
	d := testacme.NewDNS(t)
	server := testacme.NewServer(t, d, false)
	for _, zone := range []string{"shop.example.com", "proofs.example.net"} {
		d.Set("NS", zone, "ns1.host.example.")
	}
	d.Set("NS", "other.example.org", "ns1.elsewhere.example.")
	// Someone else's proof, which must survive.
	d.Set("TXT", "_acme-challenge.shop.example.com", "theirs")
	// The usual way to keep the proofs of a zone somewhere else.
	d.Set("CNAME", "_acme-challenge.api.shop.example.com", "api.proofs.example.net")

	f := setup(t, acme.Kind(nil, server.Roots), integrations.Kind{
		ID: "dns", Name: "DNS host", Fields: []integrations.Field{integrations.WritingField},
		Connect: func(s map[string]string) (any, error) {
			if s[integrations.WritingSetting] == integrations.WritingOn {
				return dnsWriter{dnsHost{d}}, nil
			}
			return dnsHost{d}, nil
		},
	})
	admin := f.signIn("admin", password)
	mia, miaID := f.user(admin, "mia", "member")
	var edge api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{miaID}}, &edge)

	var kinds []api.IntegrationKind
	admin.want(200, "GET", "/integration-kinds", nil, &kinds)
	for _, k := range kinds {
		if slices.ContainsFunc(k.Fields, func(f api.IntegrationField) bool { return f.Name == "account_key" }) {
			t.Error("people are asked for the account key")
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: dnshost.Network{Resolver: d.Resolver(), Servers: []string{d.Address}},
			Interval: time.Hour, Sync: time.Hour, Parallel: 3, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	var ca, dns api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "acme", "name": "Let's Encrypt", "settings": obj{
		"ca": "Another CA, at the address below", "directory": server.Directory, "terms": "I agree to them", "issuing": "on"}}, &ca)
	admin.want(201, "POST", "/integrations", obj{"kind": "dns", "name": "NS1", "settings": obj{}}, &dns)
	var last api.CertificateRequest
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if _, err := f.store.Exec(ctx, `UPDATE certificate_requests SET next_try_at = now() WHERE finished_at IS NULL`); err != nil {
				t.Fatal(err)
			}
			if ok() {
				return
			}
		}
		t.Fatalf("never happened: %s, %+v", what, last)
	}
	until("the syncs", func() bool {
		var all []api.Integration
		admin.want(200, "GET", "/integrations", nil, &all)
		return !slices.ContainsFunc(all, func(i api.Integration) bool {
			if i.Problem != nil {
				t.Fatal(*i.Problem)
			}
			return i.LastSuccessAt == nil
		})
	})

	request := func(names ...string) (r api.CertificateRequest) {
		t.Helper()
		mia.want(201, "POST", "/certificate-requests", obj{"integrationId": ca.Id, "profileId": "classic", "ownerTeamId": edge.Id, "names": names}, &r)
		return r
	}
	reach := func(r *api.CertificateRequest, ok func() bool) {
		t.Helper()
		until("the request", func() bool {
			mia.want(200, "GET", "/certificate-requests/"+r.Id.String(), nil, r)
			last = *r
			if r.Status == "failed" {
				t.Fatal(r.Detail)
			}
			return ok()
		})
	}
	issued := func(r *api.CertificateRequest) {
		t.Helper()
		reach(r, func() bool { return r.Status == "issued" })
		if len(r.DnsRecords) != 0 {
			t.Errorf("still shows %+v", r.DnsRecords)
		}
	}

	// Nothing is written before an admin allows it, but it still works by hand.
	r := request("www.shop.example.com")
	reach(&r, func() bool { return len(r.DnsRecords) == 1 && r.Detail != "" })
	record := r.DnsRecords[0]
	if record.Name != "_acme-challenge.www.shop.example.com" || record.System != nil || record.State != "missing" ||
		!strings.Contains(r.Detail, "by hand, because writing validation records is turned off for NS1") || d.Get("TXT", record.Name) != nil {
		t.Errorf("got %+v, %q", record, r.Detail)
	}
	d.Set("TXT", record.Name, record.Value)
	issued(&r)
	if len(d.Get("TXT", record.Name)) != 1 {
		t.Error("it removed a record that it did not write")
	}

	admin.want(200, "PUT", "/integrations/"+dns.Id.String(), obj{"name": "NS1", "enabled": true, "settings": obj{"dns_writing": "on"}}, nil)

	r = request("shop.example.com", "*.shop.example.com", "api.shop.example.com")
	issued(&r)
	clean := func() {
		t.Helper()
		until("the clean-up", func() bool {
			return slices.Equal(d.Get("TXT", "_acme-challenge.shop.example.com"), []string{"theirs"}) && len(d.Get("TXT", "api.proofs.example.net")) == 0
		})
	}
	clean()
	var log api.AuditPage
	admin.want(200, "GET", "/audit?limit=100", nil, &log)
	added := map[string]int{}
	for _, e := range log.Items {
		if strings.HasPrefix(e.Action, "dns.") {
			added[e.Action+" "+e.Target]++
		}
	}
	for _, name := range []string{"_acme-challenge.shop.example.com", "api.proofs.example.net"} {
		if want := 2 - strings.Count(name, "proofs"); added["dns.record_added "+name] != want || added["dns.record_removed "+name] != want {
			t.Errorf("logged %v", added)
		}
	}

	// A renewal asks for the same profile again.
	first := *r.CertificateId
	var renewal api.CertificateRequest
	mia.want(201, "POST", "/certificates/"+first.String()+"/renew", obj{}, &renewal)
	issued(&renewal)
	if renewal.CertificateId == nil || *renewal.CertificateId == first {
		t.Errorf("got %+v", renewal)
	}
	clean()

	// A domain that is hosted somewhere else says where.
	r = request("other.example.org")
	reach(&r, func() bool {
		return strings.Contains(r.Detail, "is at elsewhere.example and not in a system that is connected here")
	})
}
