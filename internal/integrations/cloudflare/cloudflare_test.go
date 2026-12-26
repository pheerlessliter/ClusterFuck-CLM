package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

func TestDeployments(t *testing.T) {
	now := time.Now() // once, or a new second in between makes them differ
	in := func(days int) string {
		return now.Add(time.Duration(days)*24*time.Hour + time.Hour).UTC().Format(time.RFC3339)
	}
	pack := func(id, kind, status string, days, validity int, more string) string {
		return fmt.Sprintf(`{"id":%q,"type":%q,"status":%q,"hosts":["%s.example","*.a.example"],"validity_days":%d,
			"certificates":[{"id":"r","signature":"SHA256WithRSA","status":"active","expires_on":%q},{"id":"e","signature":"ECDSAWithSHA256","status":"active","expires_on":%q},{"status":"deleted","expires_on":"2020-01-01T00:00:00Z"}]%s}`,
			id, kind, status, id, validity, in(days+1), in(days), more)
	}
	page := func(total int, items ...string) string {
		return fmt.Sprintf(`{"success":true,"result":[%s],"result_info":{"total_pages":%d}}`, strings.Join(items, ","), total)
	}
	answers := map[string]string{
		"/zones?per_page=50&page=1": page(2, `{"id":"z1","name":"a.example","status":"active","type":"full"}`, `{"id":"z9","name":"x.example","status":"pending"}`),
		"/zones?per_page=50&page=2": page(2, `{"id":"z2","name":"b.example","status":"active","type":"partial"}`, `{"id":"z3","name":"c.example","status":"active"}`),
		"/zones/z1/ssl/certificate_packs?per_page=50&page=1&status=all": page(1,
			pack("healthy", "universal", "active", 60, 90, ""),
			pack("late", "advanced", "active", 10, 90, ""),
			pack("short", "advanced", "active", 5, 14, ""),
			pack("uploaded", "sni_custom", "active", 5, 0, ""),
			pack("spare", "universal", "backup_issued", 60, 90, ""),
			pack("error", "universal", "active", 25, 90, `,"validation_errors":[{"message":"CAA forbids it."}]`),
			pack("gaveup", "advanced", "validation_timed_out", 60, 90, "")),
	}
	// Attempts that never led to a certificate. Another one serves the names of the first.
	never := func(id, hosts string) string {
		return fmt.Sprintf(`{"id":%q,"type":"universal","status":"validation_timed_out","hosts":[%s],"certificates":[]}`, id, hosts)
	}
	answers["/zones/z2/ssl/certificate_packs?per_page=50&page=1&status=all"] = page(1,
		pack("waiting", "universal", "pending_validation", 20, 90, ""), pack("works", "advanced", "active", 60, 90, ""),
		never("leftover", `"WORKS.example","www.a.example"`), never("exposed", `"works.example","deep.www.a.example"`))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/zones/z3/") { // the token may not read this one
			w.WriteHeader(http.StatusForbidden)
			return
		}
		answer, ok := answers[r.URL.RequestURI()]
		if !ok || r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write([]byte(answer))
	}))
	defer srv.Close()
	c := New(srv.URL, "secret")
	c.rest.Every = 0
	got := map[string]integrations.Deployment{}
	_, err := c.Deployments(context.Background(), nil, func(d integrations.Deployment) error {
		_, id, _ := strings.Cut(d.ExternalID, "/")
		got[id] = d
		return nil
	})
	var gaps *integrations.Incomplete
	if !errors.As(err, &gaps) || !strings.HasPrefix(gaps.Reason, "1 of 3 zones could not be read: c.example.") || !gaps.Unread("z3/1") || gaps.Unread("z2/1") {
		t.Fatalf("got %v", err)
	}
	want := map[string]integrations.RenewalState{
		"healthy": "idle", "late": "failed", "short": "idle", "uploaded": "idle", "error": "failed", "gaveup": "failed", "waiting": "needs_action",
		"works": "idle", "exposed": "failed", "leftover": "failed",
	}
	if len(got) != len(want) {
		t.Errorf("got %d deployments: %v", len(got), got)
	}
	for id, state := range want {
		if got[id].Renewal.State != state {
			t.Errorf("%s: %+v, want %s", id, got[id].Renewal, state)
		}
	}
	if d := got["healthy"]; len(d.Reported) != 2 || d.Reported[1].NotAfter.UTC().Format(time.RFC3339) != in(60) || d.Reported[0].KeyType != "RSA" || d.Reported[1].KeyType != "ECDSA" ||
		d.Reported[1].Names[0] != "healthy.example" || d.Reported[1].NotBefore.UTC().Format(time.RFC3339) != in(-30) || !d.Renewal.Automatic || d.Name != "healthy.example" {
		t.Errorf("got %+v", d)
	}
	if !got["leftover"].Unused || got["exposed"].Unused || got["gaveup"].Unused {
		t.Error("only the leftover is covered by another certificate")
	}
	if d := got["exposed"].Renewal.Detail; !strings.Contains(d, "never got a certificate") || !strings.Contains(d, "DNS is not at Cloudflare") {
		t.Errorf("got %s", d)
	}
	if got["uploaded"].Renewal.Automatic || got["uploaded"].Reported[0].KeyType != "" || got["uploaded"].Reported[0].NotBefore != nil || got["error"].Renewal.Detail != "Domain validation failed: CAA forbids it." {
		t.Errorf("got %+v and %+v", got["uploaded"], got["error"])
	}
}

func TestNothingReadable(t *testing.T) {
	zones := `{"result":[],"result_info":{"total_pages":0}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/zones" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write([]byte(zones))
	}))
	defer srv.Close()
	c := New(srv.URL, "secret")
	c.rest.Every = 0
	for _, want := range []string{"Zone Read", "no zone could be read"} {
		_, err := c.Deployments(context.Background(), nil, nil)
		var gaps *integrations.Incomplete
		if err == nil || errors.As(err, &gaps) || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
		zones = `{"result":[{"id":"z1","name":"a.example","status":"active"}],"result_info":{"total_pages":1}}`
	}
}
