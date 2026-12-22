package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"maps"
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

func workflow(c client, name string) api.Workflow {
	c.t.Helper()
	var all []api.Workflow
	c.want(200, "GET", "/workflows", nil, &all)
	at := slices.IndexFunc(all, func(f api.Workflow) bool { return f.Name == name })
	if at < 0 {
		c.t.Fatalf("no workflow %q in %+v", name, all)
	}
	return all[at]
}

func workflowInput(name string, set obj) obj {
	in := obj{"name": name, "automatic": false, "startDays": nil, "secondPerson": false, "goesLive": false, "liveHours": nil, "adminOnly": false, "isDefault": false}
	maps.Copy(in, set)
	return in
}

func addWorkflow(admin client, name string, set obj) (f api.Workflow) {
	admin.t.Helper()
	admin.want(201, "POST", "/workflows", workflowInput(name, set), &f)
	return f
}

func TestWorkflowSettings(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	olly, _ := f.user(admin, "olly", "operator")
	byHand := workflow(olly, "By hand")
	if !byHand.IsDefault || byHand.Automatic {
		t.Fatalf("got %+v", byHand)
	}
	olly.want(403, "POST", "/workflows", workflowInput("Mine", nil), nil)
	night := obj{"days": []int{6}, "from": "22:00", "to": "04:00", "zone": "Europe/Berlin"}
	for what, set := range map[string]obj{
		"default that starts": {"isDefault": true, "automatic": true},
		"zone":                {"liveHours": obj{"days": []int{6}, "from": "22:00", "to": "04:00", "zone": "Mars"}},
		"days":                {"automatic": true, "startDays": 91},
	} {
		if status := admin.do("POST", "/workflows", workflowInput(what, set), nil); status != 400 {
			t.Errorf("%s: got %d", what, status)
		}
	}
	strict := addWorkflow(admin, "Strict", obj{"automatic": true, "startDays": 20, "secondPerson": true, "liveHours": night, "adminOnly": true})
	if *strict.StartDays != 20 || strict.LiveHours.Zone != "Europe/Berlin" {
		t.Fatalf("got %+v", strict)
	}
	admin.want(409, "POST", "/workflows", workflowInput("STRICT", nil), nil)
	at := "/workflows/" + byHand.Id.String()
	admin.want(409, "PUT", at, workflowInput("By hand", nil), nil)
	admin.want(409, "DELETE", at, nil, nil)
	// Another one takes over as the default.
	next := addWorkflow(admin, "Next", obj{"isDefault": true})
	if workflow(olly, "By hand").IsDefault || !next.IsDefault {
		t.Fatal("two defaults")
	}
	olly.want(403, "DELETE", at, nil, nil)
	admin.want(204, "DELETE", at, nil, nil)
	admin.want(404, "PUT", at, workflowInput("Gone", nil), nil)
}

func TestWorkflows(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	olly, _ := f.user(admin, "olly", "operator")
	mia, miaID := f.user(admin, "mia", "member")
	moe, moeID := f.user(admin, "moe", "member")
	var edge api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{miaID, moeID}}, &edge)

	ca := testcert.NewCA(t)
	names := []string{"www.edge.example"}
	csr, _, err := certs.NewRequest(names, "ECDSA P-256")
	if err != nil {
		t.Fatal(err)
	}
	// It has 60 of its 100 days left, so it is not due by itself.
	begin := time.Now().Add(-40 * 24 * time.Hour)
	old := ca.Issue(t, testcert.Options{Names: names, NotBefore: begin, NotAfter: begin.Add(100 * 24 * time.Hour)}).Leaf
	f.fake.set(func() {
		f.fake.certs = map[string]*x509.Certificate{"old-1": old, "bare": ca.Issue(t, testcert.Options{NotAfter: time.Now().Add(9999 * time.Hour)}).Leaf}
		f.fake.answer = func(o integrations.Order) integrations.Progress {
			leaf, err := ca.Answer(o.CSR, time.Now(), time.Now().Add(100*24*time.Hour))
			if err != nil {
				t.Error(err)
			}
			return integrations.Progress{State: integrations.ProgressIssued, CertificateID: "cert-" + o.Reference,
				PEM: testcert.PEM(tls.Certificate{Certificate: [][]byte{leaf.Raw}}) + testcert.PEM(tls.Certificate{Certificate: [][]byte{ca.Cert.Raw}})}
		}
		f.fake.deployed = []integrations.Deployment{{ExternalID: "edge-1", Name: "www.edge.example", Place: "Production", Installable: true,
			Certificates: []*x509.Certificate{old}, Renewal: integrations.Renewal{State: integrations.RenewalIdle}}}
		f.fake.platform = fakePlatform{served: old, csr: csr.PEM, now: integrations.Installation{State: integrations.InstallIdle}}
	})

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
	steps := func(want string) {
		t.Helper()
		got := []string{}
		for _, s := range r.Steps {
			got = append(got, string(s.State))
		}
		if strings.Join(got, " ") != want {
			t.Fatalf("got %v, want %s", got, want)
		}
	}

	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "Both", "settings": obj{"key": "right", "issuing": "on", "installing": "on"}}, nil)
	var page api.CertificatePage
	until("sync", func() bool {
		mia.want(200, "GET", "/certificates", nil, &page)
		return page.Total == 2
	})
	path := ""
	for _, c := range page.Items {
		admin.want(204, "PUT", "/certificates/"+c.Id.String()+"/owner", obj{"teamId": edge.Id}, nil)
		if c.Name == names[0] {
			path = "/certificates/" + c.Id.String()
		}
	}

	// It never goes live in these hours, as they end before now and start again tomorrow at the earliest.
	hour := func(d time.Duration) string { return time.Now().UTC().Add(d).Format("15:04") }
	closed := obj{"days": []int{0, 1, 2, 3, 4, 5, 6}, "from": hour(-3 * time.Hour), "to": hour(-1 * time.Hour), "zone": "UTC"}
	set := obj{"automatic": true, "startDays": 90, "secondPerson": true, "liveHours": closed, "adminOnly": true}
	strict := addWorkflow(admin, "Strict", set)
	var changed struct{ Changed, Skipped int }
	use := "/workflows/" + strict.Id.String() + "/team"
	mia.want(403, "POST", use, obj{"teamId": edge.Id}, nil)
	olly.want(403, "POST", use, obj{"teamId": edge.Id}, nil)
	admin.want(200, "POST", use, obj{"teamId": edge.Id}, &changed)
	if changed.Changed != 1 || changed.Skipped != 1 || workflow(mia, "Strict").Certificates != 1 {
		t.Fatalf("got %+v", changed)
	}
	mia.want(403, "PUT", path+"/workflow", obj{"workflowId": workflow(mia, "By hand").Id}, nil)
	admin.want(409, "DELETE", "/workflows/"+strict.Id.String(), nil, nil)

	// 90 days before the end would be right away. Half of its life is the limit.
	time.Sleep(200 * time.Millisecond)
	var detail api.CertificateDetail
	mia.want(200, "GET", path, nil, &detail)
	if detail.Renewal.Request != nil || detail.Renewal.CanChange || !detail.Renewal.NeedsApproval || detail.Renewal.Workflow.Name != "Strict" {
		t.Fatalf("got %+v", detail.Renewal)
	}
	if _, err := f.store.Exec(ctx, `UPDATE certificates SET not_before = not_before - interval '30 days', not_after = not_after - interval '30 days' WHERE sha256 = $1`, fingerprint(old)); err != nil {
		t.Fatal(err)
	}
	until("automatic start", func() bool {
		mia.want(200, "GET", path, nil, &detail)
		return detail.Renewal.Request != nil
	})
	r = *detail.Renewal.Request
	if r.Status != "needs_approval" || !r.CanApprove {
		t.Fatalf("got %+v", r)
	}
	steps("done current ahead ahead ahead")
	decision := "/certificate-requests/" + r.Id.String() + "/decision"
	mia.want(200, "POST", decision, obj{"approve": false}, &r)
	steps("done stopped ahead ahead ahead")

	// Owners cannot approve their own one either.
	var preview api.ReplacementPreview
	mia.want(200, "POST", "/replacements/preview", obj{"issuers": []string{page.Items[0].Issuer}}, &preview)
	if !preview.NeedsApproval {
		t.Fatalf("got %+v", preview)
	}
	mia.want(201, "POST", path+"/renew", obj{}, &r)
	decision = "/certificate-requests/" + r.Id.String() + "/decision"
	mia.want(403, "POST", decision, obj{"approve": true}, nil)
	moe.want(200, "POST", decision, obj{"approve": true}, nil)
	get := func() { t.Helper(); mia.want(200, "GET", "/certificate-requests/"+r.Id.String(), nil, &r) }
	until("the question", func() bool { get(); return r.Status == "needs_go_ahead" })
	steps("done done done current ahead")

	// After the yes, it waits for the hours, and follows them when they change.
	mia.want(200, "POST", decision, obj{"approve": true}, nil)
	until("the hours", func() bool { get(); return strings.Contains(r.Detail, "every day from "+closed["from"].(string)) })
	steps("done done done done current")
	time.Sleep(200 * time.Millisecond)
	if get(); r.Status != "installing" {
		t.Fatalf("got %+v", r)
	}
	set["liveHours"] = nil
	admin.want(200, "PUT", "/workflows/"+strict.Id.String(), workflowInput("Strict", set), nil)
	until("live", func() bool { get(); return r.Status == "installed" })
	steps("done done done done done")
	mia.want(200, "GET", "/certificates/"+r.CertificateId.String(), nil, &detail)
	if detail.Renewal.Workflow.Name != "Strict" || detail.Renewal.CanChange {
		t.Fatalf("got %+v", detail.Renewal)
	}
}
