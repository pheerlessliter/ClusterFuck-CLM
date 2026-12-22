package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/secrets"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

const password = "correct horse battery"

var databases atomic.Int64

type fixture struct {
	t       *testing.T
	url     string
	store   *store.Store
	secrets *secrets.Box
	fake    *fakeCA
	kinds   []integrations.Kind
}

// setup gives each test its own database on the server at TEST_DATABASE_URL.
func setup(t *testing.T, more ...integrations.Kind) *fixture {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL is not set")
		}
		t.Skip("TEST_DATABASE_URL is not set")
	}
	t.Parallel()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("clm_test_%d_%d", os.Getpid(), databases.Add(1))
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		admin.Close(ctx)
	})
	cfg := admin.Config()
	st, err := store.Open(ctx, fmt.Sprintf("host=%s port=%d user=%s password='%s' dbname=%s sslmode=disable", cfg.Host, cfg.Port, cfg.User, cfg.Password, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if created, err := api.CreateFirstAdmin(ctx, st, password); err != nil || !created {
		t.Fatal(created, err)
	}
	if created, err := api.CreateFirstAdmin(ctx, st, "another password"); err != nil || created {
		t.Fatal("a second first admin was created", err)
	}
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: st, secrets: box, fake: &fakeCA{}}
	f.kinds = append(more, f.fake.kind())
	f.serve(&api.Server{})
	return f
}

// serve starts the API with these settings, and uses it from here on.
func (f *fixture) serve(s *api.Server) {
	f.t.Helper()
	s.Store, s.Version, s.Kinds, s.Secrets, s.Sync, s.ScanLocal = f.store, "test", f.kinds, f.secrets, time.Hour, true
	handler, err := s.Handler()
	if err != nil {
		f.t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	f.t.Cleanup(srv.Close)
	f.url = srv.URL + "/api/v1"
}

type client struct {
	*fixture
	cookie, bearer string
	idempotencyKey string
}

func (c client) do(method, path string, body any, out any) int {
	c.t.Helper()
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.url+path, in)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	if c.idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", c.idempotencyKey)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			c.t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, data)
		}
	}
	return res.StatusCode
}

func (c client) want(status int, method, path string, body any, out any) {
	c.t.Helper()
	var raw json.RawMessage
	var target any = &raw
	if status == http.StatusNoContent {
		target = nil
	}
	if got := c.do(method, path, body, target); got != status {
		c.t.Fatalf("%s %s: got %d, want %d: %s", method, path, got, status, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatal(err)
		}
	}
}

type obj = map[string]any

func (f *fixture) signIn(username, password string) client {
	f.t.Helper()
	body, _ := json.Marshal(obj{"username": username, "password": password})
	res, err := http.Post(f.url+"/session", "application/json", bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || len(res.Cookies()) != 1 {
		f.t.Fatalf("sign in as %s: %d", username, res.StatusCode)
	}
	c := res.Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		f.t.Fatalf("session cookie is not protected: %v", c)
	}
	return client{fixture: f, cookie: c.Name + "=" + c.Value}
}

func (f *fixture) user(admin client, name, role string) (client, string) {
	f.t.Helper()
	var u api.User
	admin.want(201, "POST", "/users", obj{"username": name, "displayName": name, "role": role, "password": password}, &u)
	return f.signIn(name, password), u.Id.String()
}

func TestSignIn(t *testing.T) {
	f := setup(t)
	nobody := client{fixture: f}
	nobody.want(200, "GET", "/meta", nil, nil)
	nobody.want(401, "GET", "/certificates", nil, nil)
	nobody.want(401, "POST", "/certificates/import", obj{"wrong": true}, nil)
	nobody.want(404, "GET", "/nothing", nil, nil)
	nobody.want(400, "POST", "/session", obj{"username": "admin"}, nil)

	admin := f.signIn("ADMIN", password)
	var me api.Me
	admin.want(200, "GET", "/me", nil, &me)
	if me.Username != "admin" || me.Role != api.Admin {
		t.Fatalf("got %+v", me)
	}

	other := f.signIn("admin", password)
	admin.want(400, "PUT", "/me/password", obj{"currentPassword": "nope", "newPassword": "a brand new password"}, nil)
	admin.want(400, "PUT", "/me/password", obj{"currentPassword": password, "newPassword": "short"}, nil)
	admin.want(204, "PUT", "/me/password", obj{"currentPassword": password, "newPassword": "a brand new password"}, nil)
	other.want(401, "GET", "/me", nil, nil)
	admin.want(200, "GET", "/me", nil, nil)
	admin.want(204, "DELETE", "/session", nil, nil)
	admin.want(401, "GET", "/me", nil, nil)

	for range 10 {
		nobody.want(401, "POST", "/session", obj{"username": "admin", "password": "wrong"}, nil)
	}
	nobody.want(429, "POST", "/session", obj{"username": "admin", "password": "a brand new password"}, nil)
}

func TestCrossSiteRequestsAreRefused(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	req, _ := http.NewRequest("POST", f.url+"/teams", strings.NewReader(`{"name":"x","memberIds":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", admin.cookie)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d", res.StatusCode)
	}
}

func TestRoles(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	viewer, viewerID := f.user(admin, "vera", "viewer")
	member, _ := f.user(admin, "mel", "member")
	operator, _ := f.user(admin, "olly", "operator")

	viewer.want(200, "GET", "/certificates", nil, nil)
	viewer.want(403, "POST", "/locations", obj{"endpoints": []string{"example.com"}}, nil)
	member.want(200, "POST", "/locations", obj{"endpoints": []string{"example.com"}}, nil)
	member.want(403, "GET", "/audit", nil, nil)
	operator.want(200, "GET", "/audit", nil, nil)
	operator.want(403, "GET", "/users", nil, nil)
	operator.want(403, "POST", "/teams", obj{"name": "x", "memberIds": []string{}}, nil)

	var me api.Me
	admin.want(200, "GET", "/me", nil, &me)
	admin.want(409, "PATCH", "/users/"+me.Id.String(), obj{"disabled": true}, nil)
	admin.want(409, "PATCH", "/users/"+me.Id.String(), obj{"role": "viewer"}, nil)
	admin.want(409, "POST", "/users", obj{"username": "VERA", "displayName": "x", "role": "viewer", "password": password}, nil)

	admin.want(200, "PATCH", "/users/"+viewerID, obj{"disabled": true}, nil)
	viewer.want(401, "GET", "/me", nil, nil)
	client{fixture: f}.want(401, "POST", "/session", obj{"username": "vera", "password": password}, nil)
}

func TestTokens(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	member, memberID := f.user(admin, "mel", "member")

	member.want(403, "POST", "/tokens", obj{"name": "x", "role": "operator", "expiresInDays": 1}, nil)
	var made api.NewApiToken
	member.want(201, "POST", "/tokens", obj{"name": "ci", "role": "member", "expiresInDays": 1}, &made)
	token := client{fixture: f, bearer: made.Secret}
	token.want(200, "POST", "/locations", obj{"endpoints": []string{"example.com"}}, nil)
	token.want(403, "POST", "/tokens", obj{"name": "y", "role": "viewer", "expiresInDays": 1}, nil)
	token.want(403, "PUT", "/me/password", obj{"currentPassword": password, "newPassword": password}, nil)

	// A token never outranks its user.
	admin.want(200, "PATCH", "/users/"+memberID, obj{"role": "viewer"}, nil)
	token.want(403, "POST", "/locations", obj{"endpoints": []string{"example.org"}}, nil)

	admin.want(404, "DELETE", "/tokens/"+made.Token.Id.String(), nil, nil)
	member.want(204, "DELETE", "/tokens/"+made.Token.Id.String(), nil, nil)
	token.want(401, "GET", "/me", nil, nil)
}

func TestImportAndReplacement(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	ca := testcert.NewCA(t)
	names := []string{"www.example.com", "example.com"}
	soon := ca.Issue(t, testcert.Options{Names: names, NotBefore: time.Now().Add(-80 * 24 * time.Hour), NotAfter: time.Now().Add(5 * 24 * time.Hour)})
	gone := ca.Issue(t, testcert.Options{Names: []string{"old.example.com"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})

	var res api.ImportResult
	admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(soon) + testcert.PEM(gone)}, &res)
	if res.Added != 2 || res.AlreadyKnown != 0 {
		t.Fatalf("got %+v", res)
	}
	admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(soon)}, &res)
	if res.Added != 0 || res.AlreadyKnown != 1 {
		t.Fatalf("a repeat import was double-counted: %+v", res)
	}
	admin.want(400, "POST", "/certificates/import", obj{"pem": "-----BEGIN PRIVATE KEY-----"}, nil)

	status := func(want string) {
		t.Helper()
		var d api.CertificateDetail
		admin.want(200, "GET", "/certificates/"+res.CertificateIds[0].String(), nil, &d)
		if string(d.Certificate.Status) != want {
			t.Fatalf("status = %s, want %s", d.Certificate.Status, want)
		}
	}
	status("expiring")
	admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(ca.Issue(t, testcert.Options{Names: names}))}, nil)
	status("replaced")

	// Still being served somewhere: the replacement was never deployed.
	if _, err := f.store.Exec(context.Background(), `WITH l AS (INSERT INTO locations (host, port) VALUES ('www.example.com', 443) RETURNING id)
		INSERT INTO sightings (certificate_id, source, location_id) SELECT $1, 'scan', id FROM l`, res.CertificateIds[0]); err != nil {
		t.Fatal(err)
	}
	status("expiring")

	var sum api.CertificateSummary
	admin.want(200, "GET", "/certificates/summary", nil, &sum)
	if want := (api.CertificateSummary{Total: 3, Expired: 1, Expiring: 1, Unowned: 3, LocationUnknown: 2, Locations: 1}); sum != want {
		t.Fatalf("got %+v, want %+v", sum, want)
	}

	for query, want := range map[string]int{
		"": 3, "?q=WWW.example": 2, "?q=%25": 0, "?q=test+root": 3, "?status=expired": 1, "?unowned=false": 0,
		"?locationUnknown=true": 2, "?limit=1": 3, "?sort=-firstSeen&status=valid": 1,
		"?q=" + soon.Leaf.SerialNumber.Text(16): 1,
	} {
		var page api.CertificatePage
		admin.want(200, "GET", "/certificates"+query, nil, &page)
		if page.Total != want {
			t.Errorf("%q: total %d, want %d", query, page.Total, want)
		}
	}
	admin.want(400, "GET", "/certificates?sort=password", nil, nil)
	admin.want(400, "GET", "/certificates?q=%00", nil, nil)
}

func TestOwnership(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	member, memberID := f.user(admin, "mel", "member")
	outsider, _ := f.user(admin, "oz", "member")
	var web, ops api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Web", "memberIds": []string{memberID}}, &web)
	admin.want(201, "POST", "/teams", obj{"name": "Ops", "memberIds": []string{}}, &ops)
	admin.want(409, "POST", "/teams", obj{"name": "web", "memberIds": []string{}}, nil)

	var res api.ImportResult
	member.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(testcert.NewCA(t).Issue(t, testcert.Options{Names: []string{"a.example"}}))}, &res)
	owner := "/certificates/" + res.CertificateIds[0].String() + "/owner"

	member.want(403, "PUT", owner, obj{"teamId": web.Id}, nil) // importing or finding it is not a claim
	admin.want(204, "PUT", owner, obj{"teamId": web.Id}, nil)
	outsider.want(403, "PUT", owner, obj{"teamId": nil}, nil)
	admin.want(409, "DELETE", "/teams/"+web.Id.String(), nil, nil)
	admin.want(400, "PUT", owner, obj{"teamId": memberID}, nil)
	member.want(204, "PUT", owner, obj{"teamId": ops.Id}, nil)
	member.want(403, "PUT", owner, obj{"teamId": web.Id}, nil) // handed over for good
	admin.want(204, "DELETE", "/teams/"+web.Id.String(), nil, nil)

	var log api.AuditPage
	admin.want(200, "GET", "/audit?limit=2", nil, &log)
	if e := log.Items[1]; e.Actor != "mel" || e.Action != "certificate.owner_changed" || e.Detail["from"] != "Web" || e.Detail["to"] != "Ops" {
		t.Fatalf("got %+v", e)
	}
	if _, err := f.store.Exec(context.Background(), `DELETE FROM audit_events`); err == nil {
		t.Fatal("audit events could be deleted")
	}
}

func TestMonitoring(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	member, _ := f.user(admin, "mel", "member")
	outsider, _ := f.user(admin, "oz", "member")

	ca := testcert.NewCA(t)
	first := ca.Issue(t, testcert.Options{Names: []string{"localhost"}})
	second := ca.Issue(t, testcert.Options{Names: []string{"localhost"}, NotAfter: time.Now().Add(200 * 24 * time.Hour)})
	var serving atomic.Pointer[tls.Certificate]
	serving.Store(&first)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return serving.Load(), nil }})
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.NotFoundHandler())
	endpoint := fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Interval: time.Hour, Parallel: 2, Poll: 20 * time.Millisecond,
			Scanner: &scan.Scanner{Roots: ca.Pool(), AllowLocal: true, Timeout: 2 * time.Second}}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	var added api.AddLocationsResult
	member.want(200, "POST", "/locations", obj{"endpoints": []string{endpoint, "https://" + endpoint + "/", "localhost:1"}}, &added)
	if added.Added != 2 {
		t.Fatalf("got %+v", added)
	}
	member.want(200, "POST", "/locations", obj{"endpoints": []string{endpoint}}, &added)
	if added.Added != 0 || added.AlreadyKnown != 1 {
		t.Fatalf("got %+v", added)
	}
	member.want(400, "POST", "/locations", obj{"endpoints": []string{"not a host"}}, nil)

	var page api.LocationPage
	deadline := time.Now().Add(10 * time.Second)
	for {
		admin.want(200, "GET", "/locations", nil, &page)
		if page.Items[0].Status != api.LocationStatusPending && page.Items[1].Status != api.LocationStatusPending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not checked: %+v", page)
		}
		time.Sleep(20 * time.Millisecond)
	}
	bad, good := page.Items[0], page.Items[1]
	if bad.Problem == nil || !strings.Contains(*bad.Problem, "refused") || good.Status != api.LocationStatusOk || len(good.Certificates) != 1 {
		t.Fatalf("got %+v and %+v", bad, good)
	}
	firstID := good.Certificates[0].Id

	check := func() {
		t.Helper()
		var job api.Job
		member.want(202, "POST", "/locations/"+good.Id.String()+"/check", nil, &job)
		for job.FinishedAt == nil && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
			member.want(200, "GET", "/jobs/"+job.Id.String(), nil, &job)
		}
		if job.Status != api.JobStatusSucceeded {
			t.Fatalf("got %+v", job)
		}
	}

	serving.Store(&second)
	check()
	var old api.CertificateDetail
	admin.want(200, "GET", "/certificates/"+firstID.String(), nil, &old)
	if old.Certificate.Status != api.CertificateStatusReplaced || old.Sightings[0].Current {
		t.Fatalf("after rotation: %+v", old)
	}

	// An outage must not look like the certificate was removed.
	l.Close()
	http.DefaultClient.CloseIdleConnections()
	check()
	admin.want(200, "GET", "/locations?q=localhost&problem=true", nil, &page)
	if page.Total != 2 {
		t.Fatalf("got %+v", page)
	}
	for _, loc := range page.Items {
		if loc.Id == good.Id && len(loc.Certificates) != 1 {
			t.Fatalf("certificate was forgotten during an outage: %+v", loc)
		}
	}

	outsider.want(403, "DELETE", "/locations/"+good.Id.String(), nil, nil)
	member.want(204, "DELETE", "/locations/"+good.Id.String(), nil, nil)
	member.want(404, "POST", "/locations/"+good.Id.String()+"/check", nil, nil)
}

// A check that finishes while the next ones are being scheduled must not be
// queued again.
func TestEachLocationIsCheckedOnce(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	const n = 400
	if _, err := f.store.Exec(ctx, `INSERT INTO locations (host, port) SELECT '127.0.0.1', g FROM generate_series(1, $1) g`, n); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&worker.Worker{Store: f.store, Interval: time.Hour, Parallel: 4, Poll: time.Millisecond,
			Scanner: &scan.Scanner{Timeout: time.Second}}).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	var jobs, unchecked int
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if err := f.store.QueryRow(ctx, `SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM locations WHERE last_checked_at IS NULL)`).Scan(&jobs, &unchecked); err != nil {
			t.Fatal(err)
		}
		if unchecked == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d locations were not checked", unchecked)
		}
	}
	if jobs != n {
		t.Fatalf("%d jobs for %d locations", jobs, n)
	}
}
