package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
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

type fakeIssuer struct{ fakeClient }

func (f fakeIssuer) Profiles(context.Context) ([]integrations.Profile, error) {
	return []integrations.Profile{{ID: "web", Name: "Web server", Fields: []integrations.ProfileField{{Name: "cost", Label: "Cost centre", Required: true}}}}, nil
}

func (f fakeIssuer) Request(_ context.Context, o integrations.Order) (integrations.Progress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.orders = append(f.orders, o)
	return integrations.Progress{ExternalID: o.Reference, State: integrations.ProgressWaiting}, f.refuse
}

func (f fakeIssuer) Progress(_ context.Context, id string) (integrations.Progress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.orders, func(o integrations.Order) bool { return o.Reference == id })
	return f.answer(f.orders[i]), nil
}

func TestRequests(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	olly, _ := f.user(admin, "olly", "operator")
	mia, miaID := f.user(admin, "mia", "member")
	max, maxID := f.user(admin, "max", "member")
	viewer, _ := f.user(admin, "vera", "viewer")
	var edge, other api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{miaID}}, &edge)
	admin.want(201, "POST", "/teams", obj{"name": "Other", "memberIds": []string{maxID}}, &other)

	ca := testcert.NewCA(t)
	issue := func(o integrations.Order, life time.Duration) *x509.Certificate {
		// Most of its life is over, so that it is due for renewal at once.
		c, err := ca.Answer(o.CSR, time.Now().Add(-10*life), time.Now().Add(life))
		if err != nil {
			t.Error(err)
		}
		return c
	}
	life := 20 * 24 * time.Hour
	good := func(o integrations.Order) integrations.Progress {
		life += 24 * time.Hour
		leaf := issue(o, life)
		text := testcert.PEM(tls.Certificate{Certificate: [][]byte{leaf.Raw}}) + testcert.PEM(tls.Certificate{Certificate: [][]byte{ca.Cert.Raw}})
		return integrations.Progress{State: integrations.ProgressIssued, CertificateID: "cert-" + o.Reference, PEM: text}
	}
	old := ca.Issue(t, testcert.Options{Names: []string{"old.example"}, NotBefore: time.Now().Add(-60 * 24 * time.Hour), NotAfter: time.Now().Add(5 * 24 * time.Hour)})
	f.fake.set(func() {
		f.fake.answer = good
		f.fake.certs = map[string]*x509.Certificate{"old-1": old.Leaf}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: fakeDNS{},
			Interval: time.Hour, Sync: time.Hour, Parallel: 3, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	hurry := func() { // the wait between looks at the CA is seconds
		if _, err := f.store.Exec(ctx, `UPDATE certificate_requests SET next_try_at = now() WHERE status = 'waiting'`); err != nil {
			t.Fatal(err)
		}
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			hurry()
			if ok() {
				return
			}
		}
		t.Fatal("never happened: " + what)
	}
	settle := func(id string, status api.CertificateRequestStatus) (r api.CertificateRequest) {
		t.Helper()
		until(string(status), func() bool {
			viewer.want(200, "GET", "/certificate-requests/"+id, nil, &r)
			return r.Status == status
		})
		return r
	}
	orders := func() (out []integrations.Order) {
		f.fake.set(func() { out = slices.Clone(f.fake.orders) })
		return out
	}

	// Requesting is off until an admin turns it on.
	var made api.Integration
	settings := obj{"region": "eu", "key": "right"}
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": settings}, &made)
	mia.want(409, "GET", "/integrations/"+made.Id.String()+"/profiles", nil, nil)
	settings["issuing"] = "on"
	admin.want(200, "PUT", "/integrations/"+made.Id.String(), obj{"name": "CA", "enabled": true, "settings": settings}, &made)
	if !made.CanIssue {
		t.Fatalf("got %+v", made)
	}
	var profiles []api.Profile
	mia.want(200, "GET", "/integrations/"+made.Id.String()+"/profiles", nil, &profiles)
	if len(profiles) != 1 || profiles[0].Fields[0].Label != "Cost centre" {
		t.Fatalf("got %+v", profiles)
	}

	ask := func(change obj) obj {
		body := obj{"integrationId": made.Id, "profileId": "web", "ownerTeamId": edge.Id, "names": []string{"WWW.new.example", "new.example", "www.new.example"}, "fields": obj{"cost": "42"}}
		for k, v := range change {
			body[k] = v
		}
		return body
	}
	viewer.want(403, "POST", "/certificate-requests", ask(nil), nil)
	max.want(403, "POST", "/certificate-requests", ask(nil), nil)
	mia.want(400, "POST", "/certificate-requests", ask(obj{"names": []string{"https://x"}}), nil)
	mia.want(400, "POST", "/certificate-requests", ask(obj{"names": []string{}}), nil)
	mia.want(400, "POST", "/certificate-requests", ask(obj{"profileId": "nope"}), nil)
	mia.want(400, "POST", "/certificate-requests", ask(obj{"fields": obj{}}), nil)
	mia.want(400, "POST", "/certificate-requests", ask(obj{"csr": "junk"}), nil)
	if n := len(orders()); n != 0 {
		t.Fatalf("%d orders reached the CA", n)
	}

	// A new certificate for your own team needs nobody's approval.
	var r api.CertificateRequest
	mia.want(201, "POST", "/certificate-requests", ask(nil), &r)
	r = settle(r.Id.String(), api.CertificateRequestStatusIssued)
	if !r.KeyStored || r.CertificateId == nil || !slices.Equal(r.Names, []string{"www.new.example", "new.example"}) || orders()[0].Fields["cost"] != "42" {
		t.Fatalf("got %+v", r)
	}
	path := "/certificates/" + r.CertificateId.String()
	var detail api.CertificateDetail
	mia.want(200, "GET", path, nil, &detail)
	if d := detail; d.Certificate.Owner == nil || d.Certificate.Owner.Name != "Edge" || !d.Renewal.Available || d.Renewal.NeedsApproval || !d.Renewal.CanGetKey || d.Renewal.Request != nil ||
		d.IssuedHere == nil || d.IssuedHere.Requester != r.Requester || *d.IssuedHere.Integration != *r.Integration {
		t.Fatalf("got %+v", d)
	}

	// The key fits, and only the owning team can have it.
	var bundle api.KeyBundle
	mia.want(200, "POST", path+"/private-key", nil, &bundle)
	if _, err := tls.X509KeyPair([]byte(bundle.Certificate+bundle.Chain), []byte(bundle.PrivateKey)); err != nil || bundle.Chain == "" {
		t.Fatal(err, bundle.Chain)
	}
	olly.want(403, "POST", path+"/private-key", nil, nil)
	admin.want(403, "POST", path+"/private-key", nil, nil)
	var leaks int
	if err := f.store.QueryRow(ctx, `SELECT count(*) FROM certificate_requests WHERE position('PRIVATE KEY' in encode(private_key, 'escape')) > 0`).Scan(&leaks); err != nil || leaks > 0 {
		t.Fatal("a key is stored in the clear", err)
	}

	// Others can see it, but need approval to renew it.
	viewer.want(403, "POST", path+"/renew", obj{}, nil)
	max.want(201, "POST", path+"/renew", obj{}, &r)
	if r.Status != "needs_approval" || r.CanApprove || !r.CanWithdraw || !r.Renewal {
		t.Fatalf("got %+v", r)
	}
	mia.want(409, "POST", path+"/renew", obj{}, nil)
	decision := func(id string) string { return "/certificate-requests/" + id + "/decision" }
	max.want(403, "POST", decision(r.Id.String()), obj{"approve": true}, nil)
	max.want(200, "POST", decision(r.Id.String()), obj{"approve": false}, &r)
	if r.Status != "rejected" {
		t.Fatalf("got %+v", r)
	}
	olly.want(201, "POST", path+"/renew", obj{}, &r)
	olly.want(403, "POST", decision(r.Id.String()), obj{"approve": true}, nil)
	time.Sleep(100 * time.Millisecond)
	if n := len(orders()); n != 1 {
		t.Fatalf("%d orders reached the CA without approval", n)
	}
	mia.want(200, "POST", decision(r.Id.String()), obj{"approve": true}, nil)
	olly.want(409, "POST", decision(r.Id.String()), obj{"approve": false}, nil)
	first := orders()[0].Reference
	r = settle(r.Id.String(), api.CertificateRequestStatusIssued)
	if o := orders()[1]; o.Replaces != "cert-"+first || *r.DecidedBy != "mia" {
		t.Fatalf("got %+v and %+v", o, r)
	}
	mia.want(200, "GET", path, nil, &detail)
	if d := detail.Renewal; d.Available || d.NewerId == nil || *d.NewerId != *r.CertificateId || !d.CanGetKey {
		t.Fatalf("got %+v", d)
	}
	mia.want(409, "POST", path+"/renew", obj{}, nil)
	path = "/certificates/" + r.CertificateId.String()

	// An admin can approve their own request, but not quietly.
	admin.want(201, "POST", path+"/renew", obj{}, &r)
	admin.want(400, "POST", decision(r.Id.String()), obj{"approve": true}, nil)
	admin.want(200, "POST", decision(r.Id.String()), obj{"approve": true, "reason": "It is 2 a.m."}, nil)
	var alert string
	if err := f.store.QueryRow(ctx, `SELECT detail FROM alerts WHERE kind = 'override'`).Scan(&alert); err != nil || !strings.Contains(alert, "It is 2 a.m.") {
		t.Fatal(alert, err)
	}
	r = settle(r.Id.String(), api.CertificateRequestStatusIssued)
	path = "/certificates/" + r.CertificateId.String()

	// Your own signing request: the key never comes here.
	csr, _, err := certs.NewRequest([]string{"new.example", "www.new.example"}, "RSA 2048")
	if err != nil {
		t.Fatal(err)
	}
	wrong, _, _ := certs.NewRequest([]string{"evil.example"}, "RSA 2048")
	mia.want(400, "POST", path+"/renew", obj{"csr": wrong.PEM}, nil)
	mia.want(201, "POST", path+"/renew", obj{"csr": csr.PEM}, &r)
	r = settle(r.Id.String(), api.CertificateRequestStatusIssued)
	path = "/certificates/" + r.CertificateId.String()
	mia.want(200, "GET", path, nil, &detail)
	if r.KeyStored || detail.Renewal.CanGetKey || detail.Certificate.KeyType != "RSA 2048" {
		t.Fatalf("got %+v and %+v", r, detail)
	}
	mia.want(404, "POST", path+"/private-key", nil, nil)

	// The answer gets lost. It is not asked again, and a sync finds the certificate.
	f.fake.set(func() { f.fake.refuse = &integrations.Unsure{Err: errors.New("the line went dead")} })
	before := len(orders())
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	r = settle(r.Id.String(), api.CertificateRequestStatusFailed)
	if !strings.Contains(r.Detail, "may have issued") || len(orders()) != before+1 {
		t.Fatalf("got %+v", r)
	}
	var open api.CertificateRequestPage
	viewer.want(200, "GET", "/certificate-requests?open=true", nil, &open)
	if open.Total != 1 || open.Items[0].Id != r.Id {
		t.Fatalf("got %+v", open)
	}
	if err := f.store.QueryRow(ctx, `SELECT detail FROM alerts WHERE kind = 'request'`).Scan(&alert); err != nil || !strings.Contains(alert, "Renewal failed.") {
		t.Fatal(alert, err)
	}
	f.fake.set(func() {
		f.fake.refuse = nil
		life += 24 * time.Hour
		f.fake.certs["lost"] = issue(f.fake.orders[before], life)
	})
	admin.want(202, "POST", "/integrations/"+made.Id.String()+"/sync", nil, nil)
	r = settle(r.Id.String(), api.CertificateRequestStatusIssued)
	path = "/certificates/" + r.CertificateId.String()

	// A plain refusal, and a certificate for some other key, are failures too.
	f.fake.set(func() {
		f.fake.answer = func(integrations.Order) integrations.Progress {
			return integrations.Progress{State: integrations.ProgressIssued, CertificateID: "x", PEM: testcert.PEM(old)}
		}
	})
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	if r = settle(r.Id.String(), api.CertificateRequestStatusFailed); !strings.Contains(r.Detail, "another key") {
		t.Fatalf("got %+v", r)
	}
	f.fake.set(func() { f.fake.answer = good })

	// A certificate that was made elsewhere can be taken over, by the renewal
	// that it is due for.
	var page api.CertificatePage
	viewer.want(200, "GET", "/certificates?q=old.example", nil, &page)
	path = "/certificates/" + page.Items[0].Id.String()
	max.want(403, "PUT", path+"/workflow", obj{"workflowId": workflow(viewer, "Automatic, asks before going live").Id}, nil)
	olly.want(204, "PUT", path+"/owner", obj{"teamId": other.Id}, nil)
	mia.want(403, "PUT", path+"/workflow", obj{"workflowId": workflow(viewer, "Automatic, asks before going live").Id}, nil)
	max.want(204, "PUT", path+"/workflow", obj{"workflowId": workflow(viewer, "Automatic, asks before going live").Id}, nil)
	until("automatic renewal", func() bool {
		viewer.want(200, "GET", path, nil, &detail)
		if r := detail.Renewal.Request; r != nil && r.Status == "failed" {
			t.Fatalf("got %+v", r)
		}
		return detail.Renewal.NewerId != nil
	})
	if o := orders(); o[len(o)-1].Replaces != "old-1" {
		t.Fatalf("got %+v", o[len(o)-1])
	}
	// The next one is due as well here, but not on the same day.
	count := len(orders())
	time.Sleep(200 * time.Millisecond)
	if n := len(orders()); n != count {
		t.Fatalf("%d more orders", n-count)
	}
	max.want(200, "GET", "/certificates/"+detail.Renewal.NewerId.String(), nil, &detail)
	if detail.Certificate.Owner == nil || detail.Certificate.Owner.Name != "Other" {
		t.Fatalf("got %+v", detail)
	}
	admin.want(409, "DELETE", "/teams/"+other.Id.String(), nil, nil)

	// Deleting the integration keeps the certificates and their keys.
	admin.want(204, "DELETE", "/integrations/"+made.Id.String(), nil, nil)
	viewer.want(200, "GET", "/certificate-requests", nil, &open)
	if open.Total < 8 {
		t.Fatalf("got %d", open.Total)
	}
}

func TestRequestIsMadeOnce(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	var team api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{}}, &team)
	var made api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": obj{"key": "right", "issuing": "on"}}, &made)
	csr, key, err := certs.NewRequest([]string{"a.example"}, "ECDSA P-256")
	if err != nil {
		t.Fatal(err)
	}
	body := obj{"integrationId": made.Id, "profileId": "web", "ownerTeamId": team.Id, "csr": csr.PEM, "fields": obj{"cost": "1"}}
	admin.idempotencyKey = "abc"
	var first, second api.CertificateRequest
	admin.want(201, "POST", "/certificate-requests", body, &first)
	admin.want(201, "POST", "/certificate-requests", body, &second)
	admin.idempotencyKey = ""
	if first.Id != second.Id || first.KeyStored || first.KeyType != "ECDSA P-256" {
		t.Fatalf("got %+v and %+v", first, second)
	}
	body["csr"] = csr.PEM + string(key)
	admin.want(400, "POST", "/certificate-requests", body, nil)

	// The server stopped halfway. Asking again could order a second one.
	if _, err := f.store.Exec(t.Context(), `UPDATE certificate_requests SET status = 'sending', sent_at = now()`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: fakeDNS{},
			Interval: time.Hour, Sync: time.Hour, Parallel: 1, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	for deadline := time.Now().Add(10 * time.Second); second.Status != "failed"; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("got %+v", second)
		}
		admin.want(200, "GET", "/certificate-requests/"+first.Id.String(), nil, &second)
	}
	f.fake.set(func() {
		if len(f.fake.orders) != 0 {
			t.Errorf("ordered %d times", len(f.fake.orders))
		}
	})
}
