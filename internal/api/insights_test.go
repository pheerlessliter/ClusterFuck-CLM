package api_test

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

// work runs a worker until the test ends.
func (f *fixture) work(w *worker.Worker) {
	w.Store, w.Kinds, w.Secrets, w.Resolver = f.store, f.kinds, f.secrets, fakeDNS{}
	w.Interval, w.Sync, w.Parallel, w.Poll = time.Hour, time.Hour, 1, 10*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	f.t.Cleanup(func() { cancel(); <-done })
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("this never happened: " + what)
}

func TestInsights(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	day := 24 * time.Hour

	public := testcert.NewCAOn(t, "Public Root", elliptic.P384())
	weak := public.Sub(t, "Weak CA", elliptic.P256())
	good := public.Sub(t, "Good CA", elliptic.P384())
	private := testcert.NewCAOn(t, "Private Root", elliptic.P256())
	stranger := testcert.NewCAOn(t, "Stranger", elliptic.P384())
	// It has the name of the good one, but not its key.
	impostor := public.Sub(t, "Good CA", elliptic.P256())
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/weak.cer" {
			w.Write(weak.Cert.Raw)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(files.Close)

	issue := func(ca *testcert.CA, name, caURL string, from, to time.Duration) string {
		return testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{name}, CAURL: caURL, NotBefore: time.Now().Add(from), NotAfter: time.Now().Add(to)}))
	}
	long := 3650 * day
	admin.want(200, "POST", "/certificates/import", obj{"pem": strings.Join([]string{
		issue(weak, "weak.example.com", files.URL+"/weak.cer", -day, long),
		issue(good, "good.example.com", "", -day, long), impostor.PEM(), good.PEM(),
		issue(private, "private.example.com", "", -day, long), private.PEM(),
		issue(stranger, "stranger.example.com", files.URL+"/nothing.cer", -day, long),
		issue(good, "soon.example.com", "", -80*day, 5*day),
		issue(good, "gone.example.com", "", -80*day, -day),
	}, "")}, nil)
	f.work(&worker.Worker{Scanner: &scan.Scanner{AllowLocal: true}, PublicRoots: public.Pool()})

	find := func(check, more string) map[string]api.Finding {
		t.Helper()
		var page api.FindingPage
		admin.want(200, "GET", "/insights/findings?limit=200&check="+check+more, nil, &page)
		out := map[string]api.Finding{}
		for _, i := range page.Items {
			out[i.Name] = i
		}
		if len(page.Items) != page.Total {
			t.Fatalf("%s: %d findings, but the total is %d", check, len(page.Items), page.Total)
		}
		return out
	}
	eventually(t, "the chains are known", func() bool {
		return len(find("p256_ca", "")) > 0 && len(find("chain_unknown", "")) == 1
	})

	p256 := find("p256_ca", "")
	if x := p256["weak.example.com"]; len(p256) != 1 || x.Severity != api.InsightSeverityCritical || !strings.Contains(x.Detail, "Weak CA") || *x.Issuer != "Weak CA" {
		t.Errorf("P-256: got %+v", p256)
	}
	if got := find("chain_unknown", ""); len(got) != 1 || got["stranger.example.com"].Severity != api.InsightSeverityInfo {
		t.Errorf("unknown chains: got %+v", got)
	}
	if got := find("expiring", ""); len(got) != 1 || got["soon.example.com"].Severity != api.InsightSeverityCritical {
		t.Errorf("expiring: got %+v", got)
	}
	if got := find("expired", ""); len(got) != 0 {
		t.Errorf("one that ended and is not in use counts: %+v", got)
	}

	var worst api.FindingPage
	admin.want(200, "GET", "/insights/findings?severity=critical", nil, &worst)
	if worst.Total != 2 || worst.Items[0].Name != "soon.example.com" {
		t.Errorf("without a check: got %+v", worst)
	}

	var detail api.CertificateDetail
	admin.want(200, "GET", "/certificates/"+p256["weak.example.com"].Id.String(), nil, &detail)
	if len(detail.Findings) != 3 || detail.Findings[0].Check != api.InsightCheckIdP256Ca {
		t.Errorf("on the certificate: got %+v", detail.Findings)
	}

	var team api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{}}, &team)
	admin.want(204, "PUT", "/certificates/"+p256["weak.example.com"].Id.String()+"/owner", obj{"teamId": team.Id}, nil)
	if got := find("p256_ca", "&ownerTeamId="+team.Id.String()); len(got) != 1 {
		t.Errorf("of the team: got %+v", got)
	}
	if got := find("p256_ca", "&unowned=true"); len(got) != 0 {
		t.Errorf("of nobody: got %+v", got)
	}

	var all api.Insights
	admin.want(200, "GET", "/insights", nil, &all)
	h := all.Health
	if h.Critical+h.Warning+h.Unknown+h.Healthy != all.Total || h.Critical != 2 || h.Unknown != 1 {
		t.Errorf("health: got %+v of %d", h, all.Total)
	}
	if all.Rotation.Manual != all.Total || len(all.Teams) != 2 || len(all.Months) != 12 {
		t.Errorf("rotation: got %+v %+v %+v", all.Rotation, all.Teams, all.Months)
	}
	if got := find("manual_rotation", ""); len(got) != all.Total-1 { // two share a name
		t.Errorf("by hand: got %d of %d", len(got), all.Total)
	}
	if all.CaWatch.State.Enabled {
		t.Error("CA reports are on without an address")
	}
	admin.want(400, "GET", "/insights/findings?check=nonsense", nil, nil)
}

// A platform that renews by itself takes a certificate out of the manual ones,
// unless another place that serves it does not.
func TestRotation(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	ca := testcert.NewCA(t)
	ctx := context.Background()
	for _, name := range []string{"auto.example.com", "mixed.example.com", "hand.example.com"} {
		admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{name}, NotBefore: time.Now().Add(-70 * 24 * time.Hour), NotAfter: time.Now().Add(20 * 24 * time.Hour)}))}, nil)
	}
	if _, err := f.store.Exec(ctx, `
		WITH i AS (INSERT INTO integrations (kind, name, settings, secrets) VALUES ('fake', 'Edge', '{}', '') RETURNING id),
		d AS (INSERT INTO deployments (integration_id, external_id, name, place, auto_renews, renewal_state, renewal_detail)
			SELECT id, x, x, 'here', x = 'auto', CASE x WHEN 'auto' THEN 'idle' ELSE 'failed' END, '' FROM i, unnest(ARRAY['auto', 'hand']) x RETURNING id, name, integration_id)
		INSERT INTO sightings (certificate_id, source, integration_id, deployment_id)
		SELECT c.id, 'integration', d.integration_id, d.id FROM certificates c JOIN d ON c.name IN (d.name || '.example.com', 'mixed.example.com')`); err != nil {
		t.Fatal(err)
	}
	var all api.Insights
	admin.want(200, "GET", "/insights", nil, &all)
	if all.Rotation != (api.Rotation{Platform: 1, Manual: 2}) {
		t.Errorf("got %+v", all.Rotation)
	}
	var page api.FindingPage
	admin.want(200, "GET", "/insights/findings?check=expiring", nil, &page)
	if page.Total != 2 {
		t.Errorf("one that renews in time counts as ending: %+v", page.Items)
	}
	admin.want(200, "GET", "/insights/findings?check=manual_rotation&q=mixed", nil, &page)
	if page.Total != 1 || page.Items[0].Detail != "Not renewed automatically at Edge: hand" {
		t.Errorf("got %+v", page.Items)
	}
	admin.want(200, "GET", "/insights/findings?check=platforms", nil, &page)
	if page.Total != 1 || page.Items[0].Kind != api.FindingKindDeployment || page.Items[0].Severity != api.InsightSeverityCritical {
		t.Errorf("got %+v", page.Items)
	}
}

func TestCAReports(t *testing.T) {
	bugs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now := time.Now().UTC().Format(time.RFC3339)
		row := func(id, summary, whiteboard, resolution string) string {
			return `{"id":` + id + `,"summary":"` + summary + `","whiteboard":"` + whiteboard + `","component":"CA Certificate Compliance","resolution":"` + resolution + `","creation_time":"` + now + `","last_change_time":"` + now + `"}`
		}
		io.WriteString(w, `{"bugs":[`+strings.Join([]string{
			row("11", "IdenTrust: Delayed revocation of TLS certificates", "[ca-compliance] [leaf-revocation-delay]", ""),
			row("12", "IdenTrust: Audit statement is late", "[ca-compliance] [audit-delay]", ""),
			row("13", "Another CA: Delayed revocation", "[ca-compliance] [leaf-revocation-delay]", ""),
		}, ",")+`]}`)
	}))
	t.Cleanup(bugs.Close)
	f := setup(t)
	f.serve(&api.Server{CAReports: bugs.URL})
	admin := f.signIn("admin", password)
	// The fake CA of these tests says that it is IdenTrust.
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "Our CA", "settings": obj{"region": "us", "key": "secret"}}, nil)
	f.work(&worker.Worker{Scanner: &scan.Scanner{}, PublicRoots: x509.NewCertPool(), CAReports: bugs.URL})

	var reports api.CaReports
	eventually(t, "the reports are read", func() bool {
		admin.want(200, "GET", "/ca-reports", nil, &reports)
		return reports.State.UpdatedAt != nil
	})
	first := reports.Cas[0]
	if len(reports.Cas) != 2 || first.Ca != "IdenTrust" || first.Used == nil || first.Used.Integrations[0] != "Our CA" || first.Open != 2 || first.Critical != 1 || first.Years[9] != 2 {
		t.Errorf("got %+v", reports)
	}
	var all api.Insights
	admin.want(200, "GET", "/insights", nil, &all)
	if w := all.CaWatch; len(w.Incidents) != 1 || w.Incidents[0].Bug != 11 || w.Incidents[0].Url != bugs.URL+"/show_bug.cgi?id=11" || w.OtherOpen != 1 {
		t.Errorf("got %+v", w)
	}
	for query, want := range map[string]int{"": 3, "?yours=true": 2, "?yours=false": 1, "?severity=critical": 2, "?ca=IdenTrust&severity=medium": 1, "?q=audit": 1, "?open=false": 0} {
		var page api.CaIncidentPage
		admin.want(200, "GET", "/ca-incidents"+query, nil, &page)
		if page.Total != want || len(page.Items) != want {
			t.Errorf("%s: got %d, want %d", query, page.Total, want)
		}
	}
}
