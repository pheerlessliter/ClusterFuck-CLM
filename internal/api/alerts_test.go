package api_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/webhook"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

func TestAlerts(t *testing.T) {
	var mu sync.Mutex
	var got []integrations.Message
	down := false
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var m integrations.Message
		json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
	}))
	t.Cleanup(hook.Close)

	f := setup(t, webhook.Kinds(nil, true)...)
	admin := f.signIn("admin", password)
	ca := testcert.NewCA(t)
	const day = 24 * time.Hour
	issue := func(name string, ends time.Duration) *x509.Certificate {
		// A long life, so that "expiring" starts 30 days before the end.
		return ca.Issue(t, testcert.Options{Names: []string{name}, NotBefore: time.Now().Add(-300 * day), NotAfter: time.Now().Add(ends + time.Hour)}).Leaf
	}
	at := func(name string, automatic bool, state integrations.RenewalState, unused bool, ends time.Duration) integrations.Deployment {
		return integrations.Deployment{ExternalID: name, Name: name, Place: "Edge", Unused: unused, Certificates: []*x509.Certificate{issue(name, ends)},
			Renewal: integrations.Renewal{Automatic: automatic, State: state, Detail: map[bool]string{true: "It is stuck."}[state == "failed"]}}
	}
	fine := []integrations.Deployment{
		at("healthy.example", true, "idle", false, 60*day),
		at("renews-itself.example", true, "idle", false, 20*day),
		at("unused.example", false, "failed", true, 5*day),
	}
	stuck, manual, late := at("stuck.example", true, "failed", false, 20*day), at("manual.example", false, "idle", false, 5*day), at("late.example", true, "idle", false, 10*day)
	soon := time.Now().Add(2*day + time.Hour)
	f.fake.set(func() {
		f.fake.deployed = append(slices.Clone(fine), stuck, manual, late)
		f.fake.domains = []integrations.Domain{{ExternalID: "d", Name: "domain.example", Validated: true, ValidUntil: &soon, Method: "DNS"}}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Kinds: f.kinds, Secrets: f.secrets, Scanner: &scan.Scanner{}, Resolver: fakeDNS{}, PublicURL: "https://clm.example/",
			Interval: time.Hour, Sync: time.Hour, Parallel: 1, Poll: 10 * time.Millisecond}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	connect := func(kind string, settings obj) string {
		t.Helper()
		var made api.Integration
		admin.want(201, "POST", "/integrations", obj{"kind": kind, "name": kind, "settings": settings}, &made)
		return "/integrations/" + made.Id.String()
	}
	run := func(path string) api.Job {
		t.Helper()
		var job api.Job
		admin.want(202, "POST", path+"/sync", nil, &job)
		for deadline := time.Now().Add(10 * time.Second); job.FinishedAt == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the sync did not finish")
			}
			admin.want(200, "GET", "/jobs/"+job.Id.String(), nil, &job)
		}
		return job
	}
	// next checks for alerts and returns what was sent, one line each.
	var hookPath string
	next := func() (title string, lines []string, m integrations.Message) {
		t.Helper()
		if job := run(hookPath); job.Error != nil {
			t.Fatal(*job.Error)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(got) > 1 {
			t.Fatalf("want one message, got %+v", got)
		}
		if len(got) == 1 {
			m, got = got[0], nil
		}
		for _, a := range m.Alerts {
			lines = append(lines, a.Title+": "+a.Detail)
		}
		return m.Title, lines, m
	}

	cdn := connect("fake", obj{"key": "right"})
	run(cdn)
	hookPath = connect("webhook", obj{"url": hook.URL})
	title, lines, m := next()
	want := []string{
		"domain.example: The domain validation ends in 2 days. Validated for fake.",
		"manual.example: The certificate ends in 5 days. Used in 1 place.",
		"late.example: The certificate ends in 10 days. Used in 1 place.",
		"stuck.example: The certificate ends in 20 days. It is stuck. fake: Edge.",
	}
	if title != "Alerts are connected. 4 things need attention" || !slices.Equal(lines, want) {
		t.Fatalf("got %q:\n%s", title, strings.Join(lines, "\n"))
	}
	if !m.Alerts[1].Urgent || m.Alerts[2].Urgent || !strings.HasPrefix(m.Alerts[1].URL, "https://clm.example/certificates/") {
		t.Errorf("got %+v", m)
	}

	if title, _, _ := next(); title != "" {
		t.Fatalf("nothing changed, but got %q", title)
	}

	// One gets worse. While the webhook is down, nothing is lost.
	sooner := time.Now().Add(12 * time.Hour)
	f.fake.set(func() {
		f.fake.deployed = append(slices.Clone(fine), stuck, late)
		f.fake.domains = []integrations.Domain{{ExternalID: "d", Name: "domain.example", Validated: true, ValidUntil: &sooner, Method: "DNS"}}
	})
	run(cdn)
	mu.Lock()
	down = true
	mu.Unlock()
	if job := run(hookPath); job.Error == nil || !strings.Contains(*job.Error, "502") {
		t.Fatalf("got %+v", job)
	}
	mu.Lock()
	down = false
	mu.Unlock()
	title, lines, m = next()
	if title != "1 thing needs attention" || len(lines) != 1 || !strings.HasPrefix(lines[0], "domain.example: The domain validation ends in 11 hours") {
		t.Fatalf("got %q: %v", title, lines)
	}
	// Its certificate no longer has a known location, so it is still ending.
	if len(m.Fixed) != 0 {
		t.Fatalf("got %+v", m)
	}

	f.fake.set(func() {
		f.fake.domains = nil
		f.fake.deployed = fine
		for i := range 40 {
			f.fake.deployed = append(f.fake.deployed, at("many-"+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".example", false, "idle", false, 3*day-2*time.Hour))
		}
	})
	run(cdn)
	title, lines, m = next()
	// The stuck certificate is no longer deployed, but it still ends soon.
	if title != "41 things need attention" || len(lines) != 15 || m.More != 26 || !slices.Equal(m.Fixed, []string{"domain.example"}) {
		t.Fatalf("got %q: %+v", title, m)
	}
}

func TestAlertsWaitForProblemsToLast(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	if _, err := f.store.Exec(ctx, `
		INSERT INTO locations (host, port, problem, unreachable, problem_since, last_checked_at) VALUES
			('blip.example', 443, 'It did not answer', true, now(), now()),
			('down.example', 443, 'It did not answer', true, now() - interval '6 hours', now()),
			('wrong.example', 443, 'The certificate does not cover this hostname', false, now(), now()),
			('expired.example', 443, 'The certificate has expired', false, now(), now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Exec(ctx, `
		INSERT INTO integrations (kind, name, settings, secrets, problem, problem_since, last_success_at, created_at) VALUES
			('fake', 'brief', '{}', '', 'No answer.', now() - interval '1 hour', now() - interval '2 hours', now() - interval '9 days'),
			('fake', 'syncs once a week', '{}', '', 'No answer.', now() - interval '1 hour', now() - interval '7 days', now() - interval '9 days'),
			('fake', 'broken', '{}', '', 'No answer.', now() - interval '7 hours', now() - interval '8 hours', now() - interval '9 days'),
			('fake', 'never worked', '{}', '', 'No answer.', now() - interval '7 hours', NULL, now() - interval '7 hours')`); err != nil {
		t.Fatal(err)
	}
	var titles []string
	if err := f.store.QueryRow(ctx, `SELECT array_agg(title ORDER BY title) FROM alerts`).Scan(&titles); err != nil {
		t.Fatal(err)
	}
	if want := []string{"broken", "down.example:443", "never worked", "wrong.example:443"}; !slices.Equal(titles, want) {
		t.Errorf("got %v", titles)
	}
}
