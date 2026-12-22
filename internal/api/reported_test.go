package api_test

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

// A platform describes certificates without sharing them.
func TestReportedCertificates(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	w := &worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{},
		Interval: time.Hour, Sync: time.Hour, Parallel: 1, Poll: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	ends := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
	describe := func(id, signature string, ends time.Time) integrations.Reported {
		return integrations.Reported{ExternalID: id, Names: []string{"WWW.shop.example", "shop.example"}, Issuer: "SomeCA", SignatureAlgorithm: signature, NotAfter: ends}
	}
	serve := func(reported ...integrations.Reported) {
		f.fake.set(func() {
			f.fake.deployed = []integrations.Deployment{{ExternalID: "1", Name: "shop.example", Place: "Zone", Reported: reported, Renewal: integrations.Renewal{State: "idle"}}}
		})
	}
	var edge api.Integration
	sync := func() {
		t.Helper()
		var job api.Job
		admin.want(202, "POST", "/integrations/"+edge.Id.String()+"/sync", nil, &job)
		for deadline := time.Now().Add(10 * time.Second); job.FinishedAt == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the sync did not finish")
			}
			admin.want(200, "GET", "/jobs/"+job.Id.String(), nil, &job)
		}
		if job.Error != nil {
			t.Fatal(*job.Error)
		}
	}
	list := func(want int) []api.Certificate {
		t.Helper()
		var page api.CertificatePage
		admin.want(200, "GET", "/certificates?sort=notAfter", nil, &page)
		if page.Total != want {
			t.Fatalf("got %d certificates, want %d: %+v", page.Total, want, page.Items)
		}
		return page.Items
	}

	serve(describe("e", "ECDSAWithSHA256", ends), describe("r", "SHA256WithRSA", ends.Add(time.Hour)))
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "Edge", "settings": obj{"key": "right"}}, &edge)
	sync()
	both := list(2)
	first := both[0]
	if !first.Reported || first.Sha256 != "" || first.NotBefore != nil || first.Status != "expiring" || first.LocationCount != 1 || first.DnsNames[1] != "www.shop.example" {
		t.Fatalf("got %+v", first)
	}
	var detail api.CertificateDetail
	admin.want(200, "GET", "/certificates/"+first.Id.String(), nil, &detail)
	if detail.Renewal.Available || len(detail.Sightings) != 1 {
		t.Fatalf("got %+v", detail)
	}
	var issuers []api.Issuer
	admin.want(200, "GET", "/certificates/issuers", nil, &issuers)
	if len(issuers) != 0 {
		t.Fatalf("what is only described cannot be replaced from here: %+v", issuers)
	}

	// Listing it again changes nothing, and the next one keeps its owner.
	var team api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Web", "memberIds": []string{}}, &team)
	admin.want(204, "PUT", "/certificates/"+first.Id.String()+"/owner", obj{"teamId": team.Id}, nil)
	sync()
	if again := list(2)[0]; again.Id != first.Id || again.Owner == nil {
		t.Fatalf("got %+v", again)
	}
	ends = ends.Add(60 * 24 * time.Hour)
	serve(describe("e2", "ECDSAWithSHA256", ends))
	sync()
	if next := list(1)[0]; next.Id == first.Id || next.Owner == nil || next.Status != "valid" {
		t.Fatalf("got %+v", next)
	}

	// The certificate itself turns up, and takes the place of its description.
	ca := testcert.NewCA(t)
	issue := func(ends time.Time) *x509.Certificate {
		return ca.Issue(t, testcert.Options{Names: []string{"shop.example", "www.shop.example"}, NotAfter: ends}).Leaf
	}
	f.fake.set(func() {
		f.fake.certs = map[string]*x509.Certificate{"other": issue(ends.Add(time.Second)), "same": issue(ends)}
	})
	sync()
	matched := func(certs []api.Certificate) (served int) {
		t.Helper()
		for _, c := range certs {
			if c.Reported {
				t.Fatalf("still only described: %+v", c)
			}
			if c.LocationCount == 1 {
				served++
				if !c.NotAfter.Equal(ends) || c.Owner == nil {
					t.Fatalf("got %+v", c)
				}
			}
		}
		return served
	}
	if n := matched(list(2)); n != 1 {
		t.Fatalf("%d are served", n)
	}
	sync() // now it is known before the platform describes it
	if n := matched(list(2)); n != 1 {
		t.Fatalf("%d are served", n)
	}
	var page api.DeploymentPage
	admin.want(200, "GET", "/deployments", nil, &page)
	if c := page.Items[0].Certificates; len(c) != 1 || page.Items[0].Problem {
		t.Fatalf("got %+v", page.Items)
	}
	f.fake.set(func() { f.fake.revoked = map[string]bool{"same": true} })
	sync()
	admin.want(200, "GET", "/deployments?problem=true", nil, &page)
	if page.Total != 1 {
		t.Fatal("a revoked certificate is served, and nothing says so")
	}

	// An RSA twin with the same names and end is another certificate.
	serve(describe("r2", "SHA256WithRSA", ends))
	sync()
	list(3)

	// A reissue with the same names and end leaves it open which is meant.
	f.fake.set(func() { f.fake.certs["twin"] = issue(ends) })
	serve(describe("e2", "ECDSAWithSHA256", ends))
	sync()
	sync()
	served := 0
	for _, c := range list(4) {
		if c.LocationCount == 1 {
			served++
			if !c.Reported {
				t.Fatalf("guessed %+v", c)
			}
		}
	}
	if served != 1 {
		t.Fatalf("%d are served", served)
	}

	admin.want(204, "DELETE", "/integrations/"+edge.Id.String(), nil, nil)
	list(3)
}
