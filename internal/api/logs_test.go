package api_test

import (
	"context"
	"crypto/x509"
	"errors"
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

// fakeLogs gives one certificate at a time. The position is how many were read.
type fakeLogs struct {
	mu     sync.Mutex
	logged map[string][]integrations.Logged // by domain
	fails  map[string]error
	quota  int // questions left, or negative for no limit
	asked  []string
}

func (f *fakeLogs) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeLogs) kind() integrations.Kind {
	return integrations.Kind{ID: "logs", Name: "Logs", Fields: []integrations.Field{{Name: "domains", Label: "Domains", Lines: true}},
		Connect: func(s map[string]string) (any, error) { return fakeWatcher{f, strings.Fields(s["domains"])}, nil }}
}

type fakeWatcher struct {
	*fakeLogs
	domains []string
}

func (f fakeWatcher) Watched() []string { return f.domains }

func (f fakeWatcher) Logged(_ context.Context, domain, position string) (integrations.LogPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.quota == 0 {
		return integrations.LogPage{}, &integrations.Busy{Reason: "Limit reached.", For: time.Hour}
	}
	f.quota--
	f.asked = append(f.asked, domain)
	if err := f.fails[domain]; err != nil {
		return integrations.LogPage{}, err
	}
	if all := f.logged[domain]; len(position) < len(all) {
		return integrations.LogPage{Found: all[len(position) : len(position)+1], Next: position + "x", More: len(position)+1 < len(all)}, nil
	}
	return integrations.LogPage{Next: position}, nil
}

func TestTransparencyLogs(t *testing.T) {
	logs := &fakeLogs{quota: -1, logged: map[string][]integrations.Logged{}, fails: map[string]error{}}
	f := setup(t, logs.kind())
	admin := f.signIn("admin", password)
	w := &worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{},
		Interval: time.Hour, Sync: 24 * time.Hour, Parallel: 1, Poll: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	sync := func(i api.Integration) string {
		t.Helper()
		var job api.Job
		admin.want(202, "POST", "/integrations/"+i.Id.String()+"/sync", nil, &job)
		for deadline := time.Now().Add(10 * time.Second); job.FinishedAt == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the sync did not finish")
			}
			admin.want(200, "GET", "/jobs/"+job.Id.String(), nil, &job)
		}
		if job.Error != nil {
			return *job.Error
		}
		return ""
	}
	list := func(want int) map[string]api.Certificate {
		t.Helper()
		var page api.CertificatePage
		admin.want(200, "GET", "/certificates", nil, &page)
		if page.Total != want {
			t.Fatalf("got %d certificates, want %d: %+v", page.Total, want, page.Items)
		}
		out := map[string]api.Certificate{}
		for _, c := range page.Items {
			out[c.Name] = c
		}
		return out
	}
	alerts := func() (n int) {
		t.Helper()
		if err := f.store.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE kind = 'certificate'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	ca := testcert.NewCA(t)
	ends := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
	issue := func(name string) *x509.Certificate {
		return ca.Issue(t, testcert.Options{Names: []string{name}, NotBefore: ends.Add(-90 * 24 * time.Hour), NotAfter: ends}).Leaf
	}
	pre := func(c *x509.Certificate) integrations.Logged {
		return integrations.Logged{X509: ca.Precertificate(t, c), Precertificate: true}
	}
	shop, blog, edge, other := issue("shop.example.com"), issue("blog.example.com"), issue("edge.example.com"), issue("www.example.org")

	// A platform that only describes a certificate, and a CA that has another one.
	f.fake.set(func() {
		f.fake.certs = map[string]*x509.Certificate{"shop": shop}
		f.fake.deployed = []integrations.Deployment{{ExternalID: "1", Name: "edge.example.com", Place: "Zone", Renewal: integrations.Renewal{State: "idle"},
			Reported: []integrations.Reported{{ExternalID: "e", Names: []string{"edge.example.com"}, NotAfter: ends}}}}
	})
	var fake, watch api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "CA", "settings": obj{"key": "right"}}, &fake)
	sync(fake)
	described := list(2)["edge.example.com"]

	logs.set(func() {
		logs.logged["example.com"] = []integrations.Logged{pre(shop), pre(blog), pre(edge), {}}
		logs.logged["example.org"] = []integrations.Logged{{X509: other}}
	})
	admin.want(201, "POST", "/integrations", obj{"kind": "logs", "name": "Logs", "settings": obj{"domains": "example.com example.org"}}, &watch)
	if problem := sync(watch); !strings.HasPrefix(problem, "1 certificates could not be read") {
		t.Fatalf("got %q", problem)
	}
	found := list(4)
	if c := found["shop.example.com"]; c.Reported || c.Sha256 == "" {
		t.Errorf("the precertificate changed the certificate: %+v", c)
	}
	if c := found["blog.example.com"]; !c.Reported || c.Sha256 != "" || c.Serial == "" || c.NotBefore == nil || c.LocationCount != 0 {
		t.Errorf("got %+v", c)
	}
	if c := found["edge.example.com"]; c.Id == described.Id || c.Serial == "" || c.LocationCount != 1 {
		t.Errorf("the description did not become the logged one: %+v", c)
	}
	if c := found["www.example.org"]; c.Reported {
		t.Errorf("got %+v", c)
	}
	if sync(fake); list(4)["edge.example.com"].Id != found["edge.example.com"].Id {
		t.Error("the platform describes the logged one as another")
	}
	var detail api.CertificateDetail
	admin.want(200, "GET", "/certificates/"+found["blog.example.com"].Id.String(), nil, &detail)
	if len(detail.Sightings) != 1 || detail.Sightings[0].Source != "log" || detail.Pem != "" || detail.Renewal.Available || detail.Renewal.Reason != "It did not come from a CA that is connected here" {
		t.Errorf("got %+v", detail)
	}
	var all []api.Integration
	admin.want(200, "GET", "/integrations", nil, &all)
	if i := all[1]; i.CertificateCount != 4 || i.DomainCount != 2 {
		t.Errorf("got %+v", i)
	}

	// All four are ending. Only the logs know blog and the one in example.org.
	if n := alerts(); n != 2 {
		t.Errorf("got %d alerts", n)
	}
	var team api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Web", "memberIds": []string{}}, &team)
	admin.want(204, "PUT", "/certificates/"+found["blog.example.com"].Id.String()+"/owner", obj{"teamId": team.Id}, nil)
	if n := alerts(); n != 3 {
		t.Errorf("got %d alerts once a team owns it", n)
	}

	// The certificates themselves turn up and complete what was known.
	f.fake.set(func() { f.fake.certs["blog"], f.fake.certs["edge"] = blog, edge })
	sync(fake)
	complete := list(4)
	for _, name := range []string{"blog.example.com", "edge.example.com"} {
		if c := complete[name]; c.Id != found[name].Id || c.Reported || c.Sha256 == "" || c.LocationCount != found[name].LocationCount {
			t.Errorf("got %+v", c)
		}
	}
	if complete["blog.example.com"].Owner == nil {
		t.Error("the owner is lost")
	}

	// A round that runs out of questions goes on where it stopped, and only then
	// starts again. One bad domain does not hold up the rest.
	settings := func(domains string) {
		t.Helper()
		admin.want(200, "PUT", "/integrations/"+watch.Id.String(), obj{"name": "Logs", "enabled": true, "syncMinutes": 1440, "settings": obj{"domains": domains}}, nil)
	}
	asked := func() (out []string) {
		logs.set(func() { out, logs.asked = logs.asked, nil })
		return out
	}
	settings("example.com example.org")
	sync(watch)
	asked()
	logs.set(func() { logs.quota = 1 })
	if problem := sync(watch); problem != "Limit reached. This goes on by itself. Domains left in this round: 1 of 2." {
		t.Fatalf("got %q", problem)
	}
	var minutes float64
	if err := f.store.QueryRow(ctx, `SELECT extract(epoch FROM next_sync_at - now()) / 60 FROM integrations WHERE id = $1`, watch.Id).Scan(&minutes); err != nil || minutes < 55 || minutes > 61 {
		t.Errorf("goes on in %f minutes, %v", minutes, err)
	}
	logs.set(func() { logs.quota = -1 })
	sync(watch)
	if got := asked(); !slices.Equal(got, []string{"example.com", "example.org"}) {
		t.Errorf("asked for %v", got)
	}
	logs.set(func() { logs.fails["example.com"] = errors.New("timeout") })
	if problem := sync(watch); problem != "example.com could not be read: timeout." {
		t.Errorf("got %q", problem)
	}
	// Someone who only looks after the round went on must still see it.
	logs.set(func() { logs.quota = 1 })
	sync(watch)
	logs.set(func() { logs.quota = -1 })
	if problem := sync(watch); problem != "example.com could not be read: timeout." {
		t.Errorf("got %q", problem)
	}
	logs.set(func() { logs.fails["example.org"] = errors.New("timeout") })
	if problem := sync(watch); problem != "logs: timeout" {
		t.Errorf("got %q", problem)
	}
	logs.set(func() { clear(logs.fails) })

	// A domain that is no longer watched takes along what only the logs knew.
	settings("example.com")
	sync(watch)
	list(3)
	settings("example.com example.org")
	sync(watch)
	list(4)
	admin.want(204, "DELETE", "/integrations/"+watch.Id.String(), nil, nil)
	if _, ok := list(3)["www.example.org"]; ok {
		t.Error("it is still there")
	}
}
