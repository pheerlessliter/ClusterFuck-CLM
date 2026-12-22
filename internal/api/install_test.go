package api_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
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

// fakePlatform has one place, which works the way Akamai does.
type fakePlatform struct {
	now     integrations.Installation
	csr     string
	served  *x509.Certificate
	next    *x509.Certificate
	did     []string
	changes int
	warning string
	refuse  error
}

type fakeInstaller struct{ fakeIssuer }

func (f fakeInstaller) Installation(_ context.Context, place string) (integrations.Installation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if place != "edge-1" {
		return integrations.Installation{}, errors.New("no such place")
	}
	return f.platform.now, nil
}

func (f fakeInstaller) Start(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.platform.did = append(f.platform.did, "start")
	f.platform.changes++
	f.platform.now.ID, f.platform.now.State, f.platform.now.Requests = fmt.Sprint("c", f.platform.changes), integrations.InstallWants, []string{f.platform.csr}
	return nil
}

func (f fakeInstaller) Upload(_ context.Context, _, id, cert, chain string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := &f.platform
	p.did = append(p.did, "upload")
	if p.refuse != nil {
		return p.refuse
	}
	block, _ := pem.Decode([]byte(cert))
	p.next, _ = x509.ParseCertificate(block.Bytes)
	switch {
	case p.warning != "":
		p.now.State, p.now.Question, p.now.Detail = integrations.InstallAsks, integrations.AskAfter, p.warning
	case p.now.Unguarded:
		p.live()
	default:
		p.now.State, p.now.Question, p.now.Detail = integrations.InstallAsks, integrations.AskLive, "It is on staging."
	}
	return nil
}

func (p *fakePlatform) live() {
	p.served, p.now = p.next, integrations.Installation{State: integrations.InstallIdle, Unguarded: p.now.Unguarded}
}

func (f fakeInstaller) Accept(_ context.Context, _ string, i integrations.Installation) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.platform.did = append(f.platform.did, "accept "+string(i.Question))
	if i.Question == integrations.AskAfter && !f.platform.now.Unguarded {
		f.platform.now.Question, f.platform.now.Detail = integrations.AskLive, "It is on staging."
		return nil
	}
	f.platform.live()
	return nil
}

func (f fakeInstaller) Serving(context.Context, string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []string{fingerprint(f.platform.served)}, nil
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func TestInstalling(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	mia, miaID := f.user(admin, "mia", "member")
	max, _ := f.user(admin, "max", "member")
	var edge api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{miaID}}, &edge)

	ca := testcert.NewCA(t)
	names := []string{"www.edge.example", "edge.example"}
	newCSR := func(names ...string) string {
		csr, _, err := certs.NewRequest(names, "ECDSA P-256")
		if err != nil {
			t.Fatal(err)
		}
		return csr.PEM
	}
	day := 24 * time.Hour
	old := ca.Issue(t, testcert.Options{Names: names, NotAfter: time.Now().Add(50 * day)})
	life := 100 * day
	f.fake.set(func() {
		f.fake.certs = map[string]*x509.Certificate{"old-1": old.Leaf}
		f.fake.answer = func(o integrations.Order) integrations.Progress {
			life += day
			leaf, err := ca.Answer(o.CSR, time.Now(), time.Now().Add(life))
			if err != nil {
				t.Error(err)
			}
			return integrations.Progress{State: integrations.ProgressIssued, CertificateID: "cert-" + o.Reference,
				PEM: testcert.PEM(tls.Certificate{Certificate: [][]byte{leaf.Raw}}) + testcert.PEM(tls.Certificate{Certificate: [][]byte{ca.Cert.Raw}})}
		}
		f.fake.deployed = []integrations.Deployment{{ExternalID: "edge-1", Name: "www.edge.example", Place: "Production", Installable: true,
			Certificates: []*x509.Certificate{old.Leaf}, Renewal: integrations.Renewal{State: integrations.RenewalIdle}}}
		f.fake.platform = fakePlatform{served: old.Leaf, csr: newCSR(names...), now: integrations.Installation{State: integrations.InstallIdle}}
	})
	platform := func(change func(p *fakePlatform)) { f.fake.set(func() { change(&f.fake.platform) }) }
	did := func() (out string) {
		platform(func(p *fakePlatform) { out, p.did = strings.Join(p.did, ", "), nil })
		return out
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: fakeDNS{},
			Interval: time.Hour, Sync: time.Hour, Parallel: 3, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	var r api.CertificateRequest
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
		t.Fatalf("never happened: %s, %+v", what, r)
	}
	settle := func(status api.CertificateRequestStatus) {
		t.Helper()
		until(string(status), func() bool {
			mia.want(200, "GET", "/certificate-requests/"+r.Id.String(), nil, &r)
			return r.Status == status
		})
	}

	settings := obj{"key": "right", "issuing": "on"}
	var made api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "Both", "settings": settings}, &made)
	var page api.CertificatePage
	until("sync", func() bool {
		mia.want(200, "GET", "/certificates", nil, &page)
		return page.Total == 1 && page.Items[0].LocationCount == 1
	})
	path := "/certificates/" + page.Items[0].Id.String()
	admin.want(204, "PUT", path+"/owner", obj{"teamId": edge.Id}, nil)
	var detail api.CertificateDetail
	mia.want(200, "GET", path, nil, &detail)
	if detail.Renewal.InstallsOn != nil {
		t.Fatalf("installs without permission: %+v", detail.Renewal)
	}
	settings["installing"] = "on"
	admin.want(200, "PUT", "/integrations/"+made.Id.String(), obj{"name": "Both", "enabled": true, "settings": settings}, nil)
	mia.want(200, "GET", path, nil, &detail)
	if on := detail.Renewal.InstallsOn; on == nil || *on != "Both: www.edge.example" || detail.Renewal.Workflow.GoesLive {
		t.Fatalf("got %+v", detail.Renewal)
	}

	// The platform's key is used, and a person decides when it goes live. Until
	// then, the old certificate is still the current one.
	decide := func(c client, code int, yes bool) {
		t.Helper()
		c.want(code, "POST", "/certificate-requests/"+r.Id.String()+"/decision", obj{"approve": yes}, nil)
	}
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	settle(api.CertificateRequestStatusNeedsGoAhead)
	if r.KeyStored || !r.CanApprove || r.Detail != "It is on staging." || r.CertificateId == nil || did() != "start, upload" {
		t.Fatalf("got %+v", r)
	}
	var waiting api.CertificateDetail
	mia.want(200, "GET", "/certificates/"+r.CertificateId.String(), nil, &waiting)
	if waiting.Renewal.Available || waiting.Renewal.NewerId != nil || !strings.Contains(waiting.Renewal.Reason, "not installed yet") {
		t.Fatalf("got %+v", waiting.Renewal)
	}
	var alert string
	if err := f.store.QueryRow(ctx, `SELECT detail FROM alerts WHERE kind = 'request'`).Scan(&alert); err != nil || !strings.Contains(alert, "Edge or an operator to say yes. It is on staging.") {
		t.Fatal(alert, err)
	}
	decide(max, 403, true)
	decide(mia, 200, false)
	time.Sleep(100 * time.Millisecond)
	if d := did(); d != "" {
		t.Fatalf("after no: %s", d)
	}

	// Renewing again carries on from there, without another certificate.
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	settle(api.CertificateRequestStatusNeedsGoAhead)
	decide(mia, 200, true)
	settle(api.CertificateRequestStatusInstalled)
	orders := func() (n int) {
		f.fake.set(func() { n = len(f.fake.orders) })
		return n
	}
	if d := did(); d != "accept live" || orders() != 1 {
		t.Fatalf("%s, %d orders", d, orders())
	}
	mia.want(200, "GET", path, nil, &detail)
	if detail.Certificate.LocationCount != 0 || detail.Renewal.NewerId == nil {
		t.Fatalf("got %+v", detail)
	}
	path = "/certificates/" + r.CertificateId.String()
	mia.want(200, "GET", path, nil, &detail)
	if detail.Certificate.LocationCount != 1 || detail.Certificate.Owner == nil || !detail.Renewal.Available || detail.Renewal.Request != nil {
		t.Fatalf("got %+v", detail)
	}

	// Without a test network, the question comes before the upload. A warning
	// comes up even if going live needs no question.
	platform(func(p *fakePlatform) {
		p.now.Unguarded, p.csr, p.warning = true, newCSR(names...), "A name is still live."
	})
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	settle(api.CertificateRequestStatusNeedsGoAhead)
	if d := did(); d != "start" || !strings.Contains(r.Detail, "goes live as soon as") {
		t.Fatalf("%s, %+v", d, r)
	}
	live := obj{"workflowId": addWorkflow(admin, "Live by hand", obj{"goesLive": true}).Id}
	max.want(403, "PUT", path+"/workflow", live, nil)
	mia.want(204, "PUT", path+"/workflow", live, nil)
	decide(mia, 200, true)
	until("the warning", func() bool {
		mia.want(200, "GET", "/certificate-requests/"+r.Id.String(), nil, &r)
		return r.Detail == "A name is still live."
	})
	decide(mia, 200, true)
	settle(api.CertificateRequestStatusInstalled)
	if d := did(); d != "upload, accept after" {
		t.Fatal(d)
	}
	path = "/certificates/" + r.CertificateId.String()

	// The platform waits for a certificate, long before the old one ends. The
	// first try fails after the CA has issued one, so the second one uses that.
	platform(func(p *fakePlatform) {
		p.warning, p.refuse = "", errors.New("not today")
		p.now = integrations.Installation{ID: "c9", State: integrations.InstallWants, Unguarded: true,
			Requests: []string{newCSR("other.example")}}
	})
	f.fake.set(func() {
		f.fake.deployed[0].Certificates = []*x509.Certificate{f.fake.platform.served}
		f.fake.deployed[0].Renewal = integrations.Renewal{State: integrations.RenewalNeedsAction, Detail: "Upload it."}
	})
	mia.want(204, "PUT", path+"/workflow", obj{"workflowId": workflow(mia, "Fully automatic").Id}, nil)
	// At most one a day starts by itself.
	if _, err := f.store.Exec(ctx, `UPDATE certificate_requests SET finished_at = finished_at - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	admin.want(202, "POST", "/integrations/"+made.Id.String()+"/sync", nil, nil)
	latest := func() {
		t.Helper()
		until("automatic renewal", func() bool {
			mia.want(200, "GET", path, nil, &detail)
			return detail.Renewal.Request != nil && detail.Renewal.Request.FinishedAt != nil
		})
		r = *detail.Renewal.Request
	}
	latest()
	if r.Status != "failed" || !strings.Contains(r.Detail, "other names") {
		t.Fatalf("got %+v", r)
	}
	platform(func(p *fakePlatform) { p.now.Requests = []string{newCSR(names...)} })
	before := orders()
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	settle(api.CertificateRequestStatusFailed)
	if !strings.Contains(r.Detail, "not today") || orders() != before+1 {
		t.Fatalf("got %+v", r)
	}
	kinds := []string{}
	rows, _ := f.store.Query(ctx, `SELECT kind FROM alerts`)
	for rows.Next() {
		var k string
		rows.Scan(&k)
		kinds = append(kinds, k)
	}
	if !slices.Equal(kinds, []string{"request"}) {
		t.Fatalf("got %v", kinds)
	}
	platform(func(p *fakePlatform) { p.refuse = nil })
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	settle(api.CertificateRequestStatusInstalled)
	if orders() != before+1 {
		t.Fatal("asked the CA again")
	}
	path = "/certificates/" + r.CertificateId.String()

	// Given up here and finished on the platform by hand.
	platform(func(p *fakePlatform) {
		p.now = integrations.Installation{State: integrations.InstallIdle}
		p.csr = newCSR(names...)
	})
	mia.want(204, "PUT", path+"/workflow", obj{"workflowId": workflow(mia, "By hand").Id}, nil)
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	settle(api.CertificateRequestStatusNeedsGoAhead)
	decide(mia, 200, false)
	platform(func(p *fakePlatform) { p.live() })
	f.fake.set(func() {
		f.fake.deployed[0].Certificates = []*x509.Certificate{f.fake.platform.served}
		f.fake.deployed[0].Renewal = integrations.Renewal{State: integrations.RenewalIdle}
	})
	admin.want(202, "POST", "/integrations/"+made.Id.String()+"/sync", nil, nil)
	settle(api.CertificateRequestStatusInstalled)
	mia.want(200, "GET", "/certificates/"+r.CertificateId.String(), nil, &detail)
	if !detail.Renewal.Available {
		t.Fatalf("got %+v", detail.Renewal)
	}
}
