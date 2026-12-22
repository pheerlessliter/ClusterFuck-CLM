package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

func TestDeployments(t *testing.T) {
	in := func(days int) string {
		return time.Now().Add(time.Duration(days)*24*time.Hour + time.Hour).UTC().Format(time.RFC3339)
	}
	pack := func(id, kind, status string, days, validity int, more string) string {
		return fmt.Sprintf(`{"id":%q,"type":%q,"status":%q,"hosts":["%s.example","*.a.example"],"validity_days":%d,
			"certificates":[{"status":"active","expires_on":%q},{"status":"active","expires_on":%q},{"status":"deleted","expires_on":"2020-01-01T00:00:00Z"}]%s}`,
			id, kind, status, id, validity, in(days+1), in(days), more)
	}
	page := func(total int, items ...string) string {
		return fmt.Sprintf(`{"success":true,"result":[%s],"result_info":{"total_pages":%d}}`, strings.Join(items, ","), total)
	}
	answers := map[string]string{
		"/zones?per_page=50&page=1": page(2, `{"id":"z1","name":"a.example","status":"active","type":"full"}`, `{"id":"z9","name":"x.example","status":"pending"}`),
		"/zones?per_page=50&page=2": page(2, `{"id":"z2","name":"b.example","status":"active","type":"partial"}`),
		"/zones/z1/ssl/certificate_packs?per_page=50&page=1&status=all": page(1,
			pack("healthy", "universal", "active", 60, 90, ""),
			pack("late", "advanced", "active", 10, 90, ""),
			pack("short", "advanced", "active", 5, 14, ""),
			pack("uploaded", "sni_custom", "active", 5, 0, ""),
			pack("spare", "universal", "backup_issued", 60, 90, ""),
			pack("error", "universal", "active", 25, 90, `,"validation_errors":[{"message":"CAA forbids it."}]`),
			pack("gaveup", "advanced", "validation_timed_out", 60, 90, "")),
		"/zones/z2/ssl/certificate_packs?per_page=50&page=1&status=all": page(1, pack("waiting", "universal", "pending_validation", 20, 90, "")),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	if _, err := c.Deployments(context.Background(), nil, func(d integrations.Deployment) error { got[d.ExternalID] = d; return nil }); err != nil {
		t.Fatal(err)
	}
	want := map[string]integrations.RenewalState{
		"healthy": "idle", "late": "failed", "short": "idle", "uploaded": "idle", "error": "failed", "gaveup": "failed", "waiting": "needs_action",
	}
	if len(got) != len(want) {
		t.Errorf("got %d deployments: %v", len(got), got)
	}
	for id, state := range want {
		if got[id].Renewal.State != state {
			t.Errorf("%s: %+v, want %s", id, got[id].Renewal, state)
		}
	}
	if d := got["healthy"]; d.EndsAt == nil || d.EndsAt.UTC().Format(time.RFC3339) != in(60) || !d.Renewal.Automatic || d.Name != "healthy.example" {
		t.Errorf("got %+v", d)
	}
	if got["uploaded"].Renewal.Automatic || got["error"].Renewal.Detail != "Domain validation failed: CAA forbids it." {
		t.Errorf("got %+v and %+v", got["uploaded"], got["error"])
	}
}
