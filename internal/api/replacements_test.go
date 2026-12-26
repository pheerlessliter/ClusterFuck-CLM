package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

func TestReplacements(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	olly, _ := f.user(admin, "olly", "operator")
	mia, miaID := f.user(admin, "mia", "member")
	max, _ := f.user(admin, "max", "member")
	viewer, _ := f.user(admin, "vera", "viewer")
	var edge api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{miaID}}, &edge)

	bad, good := testcert.NewCA(t), testcert.NewCA(t)
	good.Cert.Subject.CommonName, good.Cert.RawSubject = "Good Root", nil
	const many = 30
	old := map[string]*x509.Certificate{}
	for i := range many {
		old[fmt.Sprint("old-", i)] = bad.Issue(t, testcert.Options{Names: []string{fmt.Sprintf("h%d.example", i)}, NotAfter: time.Now().Add(300 * 24 * time.Hour)}).Leaf
	}
	// The key of this one is on the platform. This CA gives shorter lives.
	placed := bad.Issue(t, testcert.Options{Names: []string{"www.placed.example"}, NotAfter: time.Now().Add(300 * 24 * time.Hour)}).Leaf
	csr, _, err := certs.NewRequest([]string{"www.placed.example"}, "ECDSA P-256")
	if err != nil {
		t.Fatal(err)
	}
	broken := true
	peak := 0
	f.fake.set(func() {
		f.fake.certs = old
		f.fake.deployed = []integrations.Deployment{{ExternalID: "edge-1", Name: "www.placed.example", Place: "Production", Installable: true,
			Certificates: []*x509.Certificate{placed}, Renewal: integrations.Renewal{State: integrations.RenewalIdle}}}
		f.fake.platform = fakePlatform{served: placed, csr: csr.PEM, now: integrations.Installation{State: integrations.InstallIdle}}
		f.fake.answer = func(o integrations.Order) integrations.Progress {
			if broken {
				return integrations.Progress{State: integrations.ProgressFailed, Detail: "The CA is swamped"}
			}
			ca := bad
			if o.Profile == "web" {
				ca = good
			}
			leaf, err := ca.Answer(o.CSR, time.Now(), time.Now().Add(90*24*time.Hour))
			if err != nil {
				t.Error(err)
			}
			return integrations.Progress{State: integrations.ProgressIssued, CertificateID: "cert-" + o.Reference,
				PEM: testcert.PEM(tls.Certificate{Certificate: [][]byte{leaf.Raw}}) + testcert.PEM(tls.Certificate{Certificate: [][]byte{ca.Cert.Raw}})}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: fakeDNS{},
			Interval: time.Hour, Sync: time.Hour, Parallel: 3, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if _, err := f.store.Exec(ctx, `UPDATE certificate_requests SET next_try_at = now() WHERE finished_at IS NULL`); err != nil {
				t.Fatal(err)
			}
			var busy int
			if err := f.store.QueryRow(ctx, `SELECT count(*) FROM certificate_requests WHERE finished_at IS NULL AND status <> 'needs_go_ahead'`).Scan(&busy); err != nil {
				t.Fatal(err)
			}
			peak = worst(peak, busy)
			if ok() {
				return
			}
		}
		t.Fatal("never happened: " + what)
	}

	var from, to api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "Old CA", "settings": obj{"key": "right", "issuing": "on", "installing": "on"}}, &from)
	var page api.CertificatePage
	until("sync", func() bool {
		viewer.want(200, "GET", "/certificates?limit=100", nil, &page)
		return page.Total == many+1
	})
	f.fake.set(func() { f.fake.certs, f.fake.deployed = nil, f.fake.deployed[:0] })
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "New CA", "settings": obj{"key": "right", "issuing": "on"}}, &to)
	for i, c := range page.Items {
		if i%2 == 0 {
			olly.want(204, "PUT", "/certificates/"+c.Id.String()+"/owner", obj{"teamId": edge.Id}, nil)
		}
	}
	var issuers []api.Issuer
	viewer.want(200, "GET", "/certificates/issuers", nil, &issuers)
	if len(issuers) != 1 || issuers[0].Count != many+1 {
		t.Fatalf("got %+v", issuers)
	}

	// With its own CA, the one that only the platform reported cannot be renewed.
	scope := obj{"issuers": []string{issuers[0].Name}}
	var preview api.ReplacementPreview
	viewer.want(403, "POST", "/replacements/preview", scope, nil)
	mia.want(200, "POST", "/replacements/preview", scope, &preview)
	if preview.Total != many || preview.Manual != many || len(preview.Skipped) != 1 || preview.Skipped[0].Count != 1 || !preview.NeedsApproval || len(preview.Teams) != 1 {
		t.Fatalf("got %+v", preview)
	}
	scope["integrationId"], scope["profileId"], scope["fields"] = to.Id, "web", obj{"cost": "1"}
	mia.want(200, "POST", "/replacements/preview", scope, &preview)
	if preview.Total != many+1 || preview.Installed != 1 || len(preview.Skipped) != 0 {
		t.Fatalf("got %+v", preview)
	}

	// Not everything is hers, so someone else has to approve it.
	scope["note"], scope["expected"] = "Mass revocation", many
	mia.want(409, "POST", "/replacements", scope, nil)
	scope["expected"] = many + 1
	var p api.Replacement
	mia.want(201, "POST", "/replacements", scope, &p)
	path := "/replacements/" + p.Id.String()
	if p.Status != "needs_approval" || p.CanApprove || p.Target == nil || *p.Target != "New CA: Web server" || p.Counts.Pending != many+1 {
		t.Fatalf("got %+v", p)
	}
	admin.want(409, "POST", "/replacements", scope, nil)
	mia.want(403, "POST", path+"/decision", obj{"approve": true}, nil)
	max.want(403, "POST", path+"/decision", obj{"approve": true}, nil)
	max.want(403, "POST", path+"/control", obj{"action": "stop"}, nil)
	time.Sleep(100 * time.Millisecond)
	f.fake.set(func() {
		if len(f.fake.orders) > 0 {
			t.Error("ordered without approval")
		}
	})
	olly.want(200, "POST", path+"/decision", obj{"approve": true}, &p)

	// The CA fails, so it stops before asking for everything.
	state := func(status api.ReplacementStatus) {
		t.Helper()
		until(string(status), func() bool {
			mia.want(200, "GET", path, nil, &p)
			return p.Status == status
		})
	}
	state(api.ReplacementStatusPaused)
	if p.Counts.Failed < 5 || p.Counts.Pending < 20 || !strings.Contains(p.Detail, "paused by itself") || !p.CanControl {
		t.Fatalf("got %+v", p)
	}
	var kind, detail string
	if err := f.store.QueryRow(ctx, `SELECT kind, detail FROM alerts`).Scan(&kind, &detail); err != nil || kind != "replacement" {
		t.Fatal(kind, detail, err)
	}
	var single api.CertificateRequestPage
	viewer.want(200, "GET", "/certificate-requests?open=true&single=true", nil, &single)
	if single.Total != 0 {
		t.Fatalf("got %+v", single)
	}

	// One that is still on its way to failing would miss the retry.
	until("nothing in progress", func() bool {
		mia.want(200, "GET", path, nil, &p)
		return p.Counts.Working == 0
	})
	f.fake.set(func() { broken = false })
	peak = 0
	mia.want(200, "POST", path+"/control", obj{"action": "retry"}, nil)
	until("all but one", func() bool {
		mia.want(200, "GET", path, nil, &p)
		return p.Counts.NotSeen == many && p.Counts.NeedsGoAhead == 1
	})
	if peak > 20 {
		t.Fatalf("%d at once", peak)
	}
	// It is not hers to answer, unless her team owns it.
	olly.want(200, "GET", path, nil, &p)
	if len(p.Questions) != 1 || p.Questions[0].Count != 1 {
		t.Fatalf("got %+v", p.Questions)
	}
	max.want(409, "POST", path+"/go-ahead", obj{"question": p.Questions[0].Question}, nil)
	olly.want(409, "POST", path+"/go-ahead", obj{"question": "Something else?"}, nil)
	olly.want(200, "POST", path+"/go-ahead", obj{"question": p.Questions[0].Question}, nil)
	state(api.ReplacementStatusFinished)
	if p.Counts.Done != 1 || p.Counts.NotSeen != many {
		t.Fatalf("got %+v", p.Counts)
	}
	f.fake.set(func() {
		for _, o := range f.fake.orders {
			if o.Profile != "web" || o.Replaces != "" || o.Fields["cost"] != "1" {
				t.Errorf("got %+v", o)
			}
		}
	})

	// The new ones end sooner, and still count as the current ones.
	var items api.ReplacementCertificatePage
	viewer.want(200, "GET", path+"/certificates?state=not_seen&limit=1", nil, &items)
	var c api.CertificateDetail
	viewer.want(200, "GET", "/certificates/"+items.Items[0].CertificateId.String(), nil, &c)
	if items.Total != many || c.Certificate.Status != "replaced" || c.Renewal.NewerId == nil || *c.Renewal.NewerId != *items.Items[0].NewId {
		t.Fatalf("got %+v and %+v", items, c)
	}
	// Once one is seen in use, there is nothing left to check.
	if _, err := f.store.Exec(ctx, `UPDATE sightings SET deployment_id = (SELECT id FROM deployments LIMIT 1) WHERE certificate_id = $1`, *items.Items[0].NewId); err != nil {
		t.Fatal(err)
	}
	if viewer.want(200, "GET", path, nil, &p); p.Counts.Done != 2 || p.Counts.NotSeen != many-1 {
		t.Fatalf("got %+v", p.Counts)
	}
	// From now on, the new CA renews them.
	viewer.want(200, "GET", "/certificates/"+items.Items[0].NewId.String(), nil, &c)
	if c.Certificate.Status != "valid" || !c.Renewal.Available || !strings.Contains(c.Certificate.Issuer, "Good Root") {
		t.Fatalf("got %+v", c)
	}
	var left int
	if err := f.store.QueryRow(ctx, `SELECT count(*) FROM managed_certificates WHERE integration_id IS DISTINCT FROM $1`, to.Id).Scan(&left); err != nil || left > 0 {
		t.Fatal(left, err)
	}
	mia.want(200, "POST", "/replacements/preview", obj{"issuers": scope["issuers"]}, &preview)
	if preview.Total != 0 {
		t.Fatalf("got %+v", preview)
	}
}

func worst(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// A CA that revokes its certificates can also replace them itself.
func TestReplaceWithSameCA(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	olly, _ := f.user(admin, "olly", "operator")
	ca := testcert.NewCA(t)
	leaf := ca.Issue(t, testcert.Options{Names: []string{"a.example"}, NotAfter: time.Now().Add(300 * 24 * time.Hour)}).Leaf
	f.fake.set(func() {
		f.fake.certs = map[string]*x509.Certificate{"old-1": leaf}
		f.fake.answer = func(o integrations.Order) integrations.Progress {
			next, err := ca.Answer(o.CSR, time.Now(), time.Now().Add(90*24*time.Hour))
			if err != nil {
				t.Error(err)
			}
			return integrations.Progress{State: integrations.ProgressIssued, CertificateID: "new-1", PEM: testcert.PEM(tls.Certificate{Certificate: [][]byte{next.Raw}})}
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: fakeDNS{},
			Interval: time.Hour, Sync: time.Hour, Parallel: 3, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if _, err := f.store.Exec(ctx, `UPDATE certificate_requests SET next_try_at = now() WHERE finished_at IS NULL`); err != nil {
				t.Fatal(err)
			}
			if ok() {
				return
			}
		}
		t.Fatal("never happened: " + what)
	}

	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": obj{"key": "right", "issuing": "on"}}, nil)
	var page api.CertificatePage
	until("sync", func() bool {
		olly.want(200, "GET", "/certificates", nil, &page)
		return page.Total == 1
	})
	var p api.Replacement
	olly.want(201, "POST", "/replacements", obj{"issuers": []string{page.Items[0].Issuer}, "note": "Mass revocation", "expected": 1}, &p)
	path := "/replacements/" + p.Id.String()
	// Not even an operator approves their own batch. An admin needs a reason only for their own.
	olly.want(403, "POST", path+"/decision", obj{"approve": true}, nil)
	admin.want(200, "POST", path+"/decision", obj{"approve": true}, nil)
	until("finished", func() bool {
		olly.want(200, "GET", path, nil, &p)
		return p.Status == api.ReplacementStatusFinished
	})
	if p.Target != nil || p.Counts.NotSeen != 1 {
		t.Fatalf("got %+v", p)
	}
	f.fake.set(func() {
		if len(f.fake.orders) != 1 || f.fake.orders[0].Replaces != "old-1" {
			t.Errorf("got %+v", f.fake.orders)
		}
	})
	// The old one is out of scope now, and the date leaves out the new one.
	// Certificates have whole seconds.
	var preview api.ReplacementPreview
	olly.want(200, "POST", "/replacements/preview", obj{"issuers": p.Issuers, "issuedBefore": p.CreatedAt.Add(-time.Second)}, &preview)
	if preview.Total != 0 {
		t.Fatalf("got %+v", preview)
	}
}
