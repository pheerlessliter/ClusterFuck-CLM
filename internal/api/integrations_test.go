package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

// fakeCA is an integration whose contents a test can change.
type fakeCA struct {
	mu       sync.Mutex
	certs    map[string]*x509.Certificate
	revoked  map[string]bool
	domains  []integrations.Domain
	zones    []integrations.Zone
	deployed []integrations.Deployment
	gaps     *integrations.Incomplete

	orders []integrations.Order
	refuse error // what Request returns, after it has kept the order
	answer func(integrations.Order) integrations.Progress

	platform fakePlatform
}

func (f *fakeCA) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeCA) kind() integrations.Kind {
	return integrations.Kind{
		ID: "fake", Name: "Fake CA",
		CA: func(map[string]string) string { return "IdenTrust" },
		Fields: []integrations.Field{
			{Name: "region", Label: "Region", Options: []string{"us", "eu"}},
			{Name: "key", Label: "Key", Secret: true},
			integrations.IssuingField,
			integrations.InstallingField,
		},
		Connect: func(s map[string]string) (any, error) {
			if s[integrations.InstallingSetting] == integrations.InstallingOn {
				return fakeInstaller{fakeIssuer{fakeClient{f, s["key"]}}}, nil
			}
			if s[integrations.IssuingSetting] == integrations.IssuingOn {
				return fakeIssuer{fakeClient{f, s["key"]}}, nil
			}
			return fakeClient{f, s["key"]}, nil
		},
	}
}

type fakeClient struct {
	*fakeCA
	key string
}

func (f fakeClient) Certificates(_ context.Context, known map[string]integrations.Known, save func(integrations.Certificate) error) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.key != "right" {
		return 0, errors.New("wrong key")
	}
	for id, cert := range f.certs {
		c := integrations.Certificate{ExternalID: id}
		before, have := known[id]
		if !have || f.revoked[id] && !before.Revoked {
			c.X509 = cert
		}
		if f.revoked[id] {
			now := time.Now()
			c.RevokedAt = &now
		}
		if err := save(c); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

func (f fakeClient) Domains(context.Context) ([]integrations.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.domains, nil
}

func (f fakeClient) Zones(context.Context) ([]integrations.Zone, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.zones, nil
}

// fakeDNS holds the nameserver of each zone.
type fakeDNS map[string]string

func (f fakeDNS) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	switch host := f[name]; host {
	case "":
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	case "broken":
		return nil, errors.New("timeout")
	default:
		return []*net.NS{{Host: host}}, nil
	}
}

func (f fakeDNS) LookupCNAME(_ context.Context, name string) (string, error) { return name, nil }

func (f fakeDNS) PublicTXT(context.Context, []string, string) ([]string, error) { return nil, nil }

func (f fakeClient) Deployments(_ context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.deployed {
		if err := save(d); err != nil {
			return 0, err
		}
	}
	if f.gaps != nil {
		return 0, f.gaps
	}
	return 0, nil
}

func TestDeployments(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	ca := testcert.NewCA(t)
	names := []string{"www.example"}
	old := ca.Issue(t, testcert.Options{Names: names, NotAfter: time.Now().Add(50 * 24 * time.Hour)})
	renewed := ca.Issue(t, testcert.Options{Names: names})
	sum := sha256.Sum256(renewed.Leaf.Raw)

	later := time.Now().Add(time.Hour)
	endsAt := &later
	deploy := func(state integrations.RenewalState, d integrations.Deployment) {
		d.ExternalID, d.Name, d.Place = "1", "www.example", "Production"
		d.Renewal = integrations.Renewal{Automatic: true, State: state, Detail: "Because."}
		f.fake.set(func() {
			f.fake.deployed = []integrations.Deployment{d, {ExternalID: "2", Name: "new.example", Names: []string{"API.new.example"}, EndsAt: endsAt, Place: "Production", Renewal: integrations.Renewal{State: "idle"}}}
		})
	}
	deploy("needs_action", integrations.Deployment{Certificates: []*x509.Certificate{old.Leaf}})
	w := &worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{},
		Interval: time.Hour, Sync: time.Hour, Parallel: 1, Poll: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	var made api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "CDN", "settings": obj{"key": "right"}}, &made)
	var connected []api.Integration
	run := func() (job api.Job) {
		t.Helper()
		admin.want(202, "POST", "/integrations/"+made.Id.String()+"/sync", nil, &job)
		for deadline := time.Now().Add(10 * time.Second); job.FinishedAt == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the sync did not finish")
			}
			admin.want(200, "GET", "/jobs/"+job.Id.String(), nil, &job)
		}
		return job
	}
	sync := func() {
		t.Helper()
		if job := run(); job.Error != nil {
			t.Fatal(*job.Error)
		}
	}
	sync()
	// A newer certificate exists, but the old one is still what is served.
	admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(renewed)}, nil)

	var page api.DeploymentPage
	admin.want(200, "GET", "/deployments", nil, &page)
	first := page.Items[0]
	if page.Total != 2 || !first.Problem || first.Renewal.State != "needs_action" || len(first.Certificates) != 1 || first.Certificates[0].Status != "valid" || page.Items[1].Problem {
		t.Fatalf("got %+v", page)
	}
	oldID := first.Certificates[0].Id // later pages reuse the slice
	var totals api.CertificateSummary
	admin.want(200, "GET", "/certificates/summary", nil, &totals)
	if totals.Deployments != 2 || totals.DeploymentProblems != 1 || totals.LocationUnknown != 1 {
		t.Fatalf("got %+v", totals)
	}

	sync()
	admin.want(200, "GET", "/deployments?q=cdn&problem=true", nil, &page)
	if page.Total != 1 || !page.Items[0].Renewal.Since.Equal(first.Renewal.Since) {
		t.Fatalf("an unchanged problem looks new: %+v", page)
	}

	// The renewal goes out. The new certificate was already known.
	deploy("idle", integrations.Deployment{Known: []string{hex.EncodeToString(sum[:])}})
	sync()
	admin.want(200, "GET", "/deployments?q=www", nil, &page)
	if c := page.Items[0].Certificates; page.Items[0].Problem || len(c) != 1 || !c[0].NotAfter.Equal(renewed.Leaf.NotAfter) {
		t.Fatalf("got %+v", page)
	}
	var detail api.CertificateDetail
	admin.want(200, "GET", "/certificates/"+oldID.String(), nil, &detail)
	if detail.Certificate.Status != "replaced" || detail.Sightings[0].Current || *detail.Sightings[0].Location != "www.example" {
		t.Fatalf("got %+v", detail)
	}

	// The platform says that a certificate it does not share has ended.
	past := time.Now().Add(-time.Hour)
	endsAt = &past
	deploy("idle", integrations.Deployment{})
	sync()
	admin.want(200, "GET", "/deployments?q=api.new&problem=true", nil, &page)
	if page.Total != 1 || page.Items[0].EndsAt == nil {
		t.Fatalf("got %+v", page)
	}

	// Stored but served nowhere: no location, and no problem.
	deploy("failed", integrations.Deployment{Certificates: []*x509.Certificate{renewed.Leaf}, Unused: true})
	sync()
	admin.want(200, "GET", "/deployments?q=www", nil, &page)
	if d := page.Items[0]; d.Problem || d.InUse {
		t.Fatalf("got %+v", d)
	}
	admin.want(200, "GET", "/certificates/"+page.Items[0].Certificates[0].Id.String(), nil, &detail)
	if detail.Certificate.LocationCount != 0 || !slices.ContainsFunc(detail.Sightings, func(s api.Sighting) bool { return s.Current && !s.InUse }) {
		t.Fatalf("got %+v", detail)
	}

	// Part of the platform cannot be read. Only what is really gone goes.
	f.fake.set(func() {
		f.fake.deployed = nil
		f.fake.gaps = &integrations.Incomplete{Reason: "1 of 2 accounts could not be read.", Unread: func(id string) bool { return id == "1" }}
	})
	admin.want(200, "GET", "/integrations", nil, &connected)
	before := connected[0].LastSuccessAt
	if connected[0].DeploymentCount != 2 {
		t.Fatalf("got %+v", connected)
	}
	if job := run(); job.Status != api.JobStatusSucceeded || job.Error == nil {
		t.Fatalf("got %+v", job)
	}
	admin.want(200, "GET", "/deployments", nil, &page)
	admin.want(200, "GET", "/integrations", nil, &connected)
	if page.Total != 1 || page.Items[0].Name != "www.example" || *connected[0].Problem != f.fake.gaps.Reason || !connected[0].LastSuccessAt.Equal(*before) {
		t.Fatalf("got %+v and %+v", page, connected)
	}

	f.fake.set(func() { f.fake.gaps = nil })
	sync()
	admin.want(200, "GET", "/deployments", nil, &page)
	if page.Total != 0 {
		t.Fatalf("got %+v", page)
	}
}

func TestIntegrations(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	operator, _ := f.user(admin, "olly", "operator")
	viewer, _ := f.user(admin, "vera", "viewer")

	ca := testcert.NewCA(t)
	one := ca.Issue(t, testcert.Options{Names: []string{"one.example"}})
	two := ca.Issue(t, testcert.Options{Names: []string{"two.example"}})
	soon, later := time.Now().Add(10*24*time.Hour), time.Now().Add(90*24*time.Hour)
	f.fake.set(func() {
		f.fake.certs = map[string]*x509.Certificate{"1": one.Leaf, "2": two.Leaf}
		f.fake.revoked = map[string]bool{}
		f.fake.domains = []integrations.Domain{
			{ExternalID: "a", Name: "one.example", Validated: true, ValidUntil: &later, Method: "DNS record"},
			{ExternalID: "b", Name: "two.example", Validated: true, ValidUntil: &soon, Method: "DNS record"},
			{ExternalID: "c", Name: "three.example", Method: "DNS record"},
		}
		f.fake.zones = []integrations.Zone{
			{ExternalID: "z1", Name: "one.example", Place: "abandoned", Nameservers: []string{"ns-9.awsdns-09.org"}},
			{ExternalID: "z2", Name: "one.example", Place: "web-team", Nameservers: []string{"ns-1.awsdns-01.org."}},
			{ExternalID: "z3", Name: "dev.one.example", Nameservers: []string{"ns-1.awsdns-01.org."}},
			{ExternalID: "z4", Name: "three.example", Nameservers: []string{"ns-1.awsdns-01.org."}},
			{ExternalID: "z5", Name: "mark.example", Provider: "MarkMonitor"},
			{ExternalID: "z6", Name: "one.example", Place: "old", Provider: "MarkMonitor"},
			{ExternalID: "z7", Name: "parked.example", Provider: "MarkMonitor"},
		}
	})

	// Already imported by hand: it must not be counted twice.
	admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(one)}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{},
			Resolver: fakeDNS{"com.": "a.gtld-servers.net.", "one.example.": "NS-1.awsdns-01.org.", "three.example.": "broken", "mark.example.": "ns1.markmonitor.com."},
			Interval: time.Hour, Sync: time.Hour, Parallel: 2, Poll: 20 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	settings := obj{"region": "eu", "key": "wrong"}
	operator.want(403, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": settings}, nil)
	admin.want(400, "POST", "/integrations", obj{"kind": "nope", "name": "CA", "settings": settings}, nil)
	admin.want(400, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": obj{"region": "eu"}}, nil)
	admin.want(400, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": obj{"region": "mars", "key": "x"}}, nil)
	admin.want(400, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": obj{"key": "x", "typo": "x"}}, nil)
	var made api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": settings}, &made)
	admin.want(409, "POST", "/integrations", obj{"kind": "fake", "name": "ca", "settings": settings}, nil)
	path := "/integrations/" + made.Id.String()

	settled := func() api.Integration {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			var all []api.Integration
			viewer.want(200, "GET", "/integrations", nil, &all)
			if !all[0].Syncing {
				return all[0]
			}
		}
		t.Fatal("the sync did not finish")
		panic("unreachable")
	}
	got := settled()
	if got.Problem == nil || !strings.Contains(*got.Problem, "wrong key") || got.LastSuccessAt != nil || got.DomainCount != 3 {
		t.Fatalf("after a wrong key: %+v", got)
	}

	admin.want(200, "PUT", path, obj{"name": "CA", "enabled": true, "settings": obj{"region": "eu", "key": "right"}}, nil)
	if got = settled(); got.Problem != nil || got.LastSuccessAt == nil || got.CertificateCount != 2 {
		t.Fatalf("after the right key: %+v", got)
	}
	if _, leaked := got.Settings["key"]; leaked || got.Settings["region"] != "eu" {
		t.Fatalf("settings: %v", got.Settings)
	}
	var sum api.CertificateSummary
	viewer.want(200, "GET", "/certificates/summary", nil, &sum)
	if sum.Total != 2 || sum.Revoked != 0 || sum.LocationUnknown != 2 {
		t.Fatalf("got %+v", sum)
	}

	var domains api.DomainPage
	viewer.want(200, "GET", "/domains", nil, &domains)
	if domains.Total != 3 || domains.Items[0].Status != "expiring" || domains.Items[1].Status != "valid" || domains.Items[2].Status != "pending" {
		t.Fatalf("got %+v", domains)
	}
	if two, three := domains.Items[0].Dns, domains.Items[2].Dns; two == nil || two.Zone != "" || three != nil {
		t.Fatalf("no nameservers is not the same as not knowing: %+v and %+v", two, three)
	}
	viewer.want(200, "GET", "/domains?q=Web-Team", nil, &domains)
	if d := domains.Items[0].Dns; domains.Total != 1 || d.Zone != "one.example" || d.Provider != "Route 53" || *d.Place != "web-team" || *d.Integration != "CA" {
		t.Fatalf("got %+v", domains)
	}
	viewer.want(200, "GET", "/domains?q=TWO&status=expiring", nil, &domains)
	if domains.Total != 1 || domains.Items[0].Integration != "CA" {
		t.Fatalf("got %+v", domains)
	}

	var zones api.ZonePage
	viewer.want(200, "GET", "/zones", nil, &zones)
	var states []string
	for _, z := range zones.Items {
		states = append(states, strings.TrimSpace(z.Name+" "+z.Place)+": "+string(z.Status))
	}
	slices.Sort(states)
	if want := []string{"dev.one.example: undelegated", "mark.example: in_use", "one.example abandoned: elsewhere", "one.example old: elsewhere",
		"one.example web-team: in_use", "parked.example: undelegated", "three.example: unknown"}; zones.Total != 7 || !slices.Equal(states, want) {
		t.Fatalf("got %q", states)
	}
	if first, last := zones.Items[0], zones.Items[6]; first.Status != "undelegated" || first.Public == nil || first.Public.Provider != "" || last.Status != "in_use" || last.Public.Provider != "Route 53" {
		t.Fatalf("got %+v and %+v", first.Public, last.Public)
	}
	viewer.want(200, "GET", "/zones?q=MARKMONITOR&status=in_use", nil, &zones)
	if zones.Total != 1 || zones.Items[0].Name != "mark.example" {
		t.Fatalf("got %+v", zones)
	}
	viewer.want(200, "GET", "/zones?status=unknown", nil, &zones)
	if zones.Total != 1 || zones.Items[0].Public != nil {
		t.Fatalf("got %+v", zones)
	}

	// A blank secret keeps the stored one. A later revocation and a removed
	// domain are both picked up.
	f.fake.set(func() {
		f.fake.revoked["2"] = true
		f.fake.domains = f.fake.domains[:1]
	})
	admin.want(200, "PUT", path, obj{"name": "CA 2", "enabled": true, "settings": obj{"region": "us", "key": ""}}, nil)
	if got = settled(); got.Problem != nil || got.DomainCount != 1 || got.Name != "CA 2" {
		t.Fatalf("got %+v", got)
	}
	var page api.CertificatePage
	viewer.want(200, "GET", "/certificates?status=revoked", nil, &page)
	if page.Total != 1 || page.Items[0].Name != "two.example" {
		t.Fatalf("got %+v", page)
	}
	var detail api.CertificateDetail
	viewer.want(200, "GET", "/certificates/"+page.Items[0].Id.String(), nil, &detail)
	if detail.RevokedAt == nil || len(detail.Sightings) != 1 || *detail.Sightings[0].Integration != "CA 2" {
		t.Fatalf("got %+v", detail)
	}

	viewer.want(403, "POST", path+"/sync", nil, nil)
	operator.want(202, "POST", path+"/sync", nil, nil)
	settled()
	admin.want(200, "PUT", path, obj{"name": "CA 2", "enabled": false, "settings": obj{}}, nil)
	operator.want(409, "POST", path+"/sync", nil, nil)

	var log api.AuditPage
	var stored []byte
	raw := new(bytes.Buffer)
	admin.want(200, "GET", "/audit", nil, &log)
	for _, e := range log.Items {
		for _, v := range e.Detail {
			raw.WriteString(toJSON(t, v))
		}
	}
	if err := f.store.QueryRow(ctx, `SELECT secrets FROM integrations`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw.String(), `"right"`) || bytes.Contains(stored, []byte("right")) {
		t.Fatal("the secret was stored in the clear")
	}

	operator.want(403, "DELETE", path, nil, nil)
	admin.want(204, "DELETE", path, nil, nil)
	admin.want(404, "DELETE", path, nil, nil)
	viewer.want(200, "GET", "/certificates/summary", nil, &sum)
	viewer.want(200, "GET", "/domains", nil, &domains)
	if sum.Total != 2 || sum.Revoked != 1 || domains.Total != 0 {
		t.Fatalf("after disconnecting: %+v, %d domains", sum, domains.Total)
	}
}

func TestSyncIntervals(t *testing.T) {
	pager := integrations.Kind{ID: "pager", Name: "Pager", Alerts: true, Connect: func(map[string]string) (any, error) { return quietPager{}, nil }}
	f := setup(t, pager)
	admin := f.signIn("admin", password)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{},
			Interval: time.Hour, Sync: time.Hour, Parallel: 2, Poll: 10 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	var kinds []api.IntegrationKind
	admin.want(200, "GET", "/integration-kinds", nil, &kinds)
	if kinds[0].DefaultSyncMinutes != 5 || kinds[1].DefaultSyncMinutes != 60 {
		t.Fatalf("got %+v", kinds)
	}

	// next waits for the sync to end and returns the time from it to the next.
	next := func(id string) (time.Duration, api.Integration) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var all []api.Integration
			admin.want(200, "GET", "/integrations", nil, &all)
			for _, i := range all {
				if i.Id.String() == id && !i.Syncing {
					return i.NextSyncAt.Sub(*i.LastSyncAt), i
				}
			}
		}
		t.Fatal("the sync did not finish")
		panic("unreachable")
	}
	create := func(in obj) string {
		t.Helper()
		var made api.Integration
		admin.want(201, "POST", "/integrations", in, &made)
		return made.Id.String()
	}

	right := obj{"key": "right"}
	for _, bad := range []any{4, 43201, 7.5, "60"} {
		admin.want(400, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": right, "syncMinutes": bad}, nil)
	}
	id := create(obj{"kind": "fake", "name": "CA", "settings": right, "syncMinutes": 1440})
	if every, i := next(id); every != 24*time.Hour || *i.SyncMinutes != 1440 {
		t.Fatalf("got %v and %+v", every, i)
	}
	put := func(in obj) {
		t.Helper()
		in["name"], in["enabled"] = "CA", true
		admin.want(200, "PUT", "/integrations/"+id, in, nil)
	}
	put(obj{"settings": obj{}, "syncMinutes": 360})
	if every, _ := next(id); every != 6*time.Hour {
		t.Fatalf("got %v", every)
	}
	// A failure is tried again soon, but not sooner than asked for.
	put(obj{"settings": obj{"key": "wrong"}, "syncMinutes": 1440})
	if every, i := next(id); every != 10*time.Minute || i.Problem == nil {
		t.Fatalf("got %v and %+v", every, i)
	}
	put(obj{"settings": obj{}, "syncMinutes": 5})
	if every, _ := next(id); every != 5*time.Minute {
		t.Fatalf("got %v", every)
	}
	var since, still *time.Time
	const problemSince = `SELECT problem_since FROM integrations WHERE id = $1`
	if err := f.store.QueryRow(ctx, problemSince, id).Scan(&since); err != nil || since == nil {
		t.Fatal(since, err)
	}
	put(obj{"settings": obj{}, "syncMinutes": 5})
	next(id)
	if err := f.store.QueryRow(ctx, problemSince, id).Scan(&still); err != nil || still == nil || !still.Equal(*since) {
		t.Fatal(since, still, err)
	}
	put(obj{"settings": right})
	if every, i := next(id); every != time.Hour || i.SyncMinutes != nil {
		t.Fatalf("got %v and %+v", every, i)
	}
	if err := f.store.QueryRow(ctx, problemSince, id).Scan(&since); err != nil || since != nil {
		t.Fatal(since, err)
	}
	var off api.Integration
	admin.want(200, "PUT", "/integrations/"+id, obj{"name": "CA", "enabled": false, "settings": obj{}}, &off)
	if off.NextSyncAt != nil {
		t.Fatalf("got %+v", off)
	}

	if every, _ := next(create(obj{"kind": "pager", "name": "Pager", "settings": obj{}})); every != 5*time.Minute {
		t.Fatalf("got %v", every)
	}
	if every, _ := next(create(obj{"kind": "pager", "name": "Daily", "settings": obj{}, "syncMinutes": 1440})); every != 24*time.Hour {
		t.Fatalf("got %v", every)
	}
}

type quietPager struct{}

func (quietPager) Notify(context.Context, integrations.Message) error { return nil }

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
