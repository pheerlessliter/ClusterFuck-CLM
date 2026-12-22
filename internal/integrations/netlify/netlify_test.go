package netlify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

func TestDeployments(t *testing.T) {
	soon := time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339)
	answers := map[string]string{
		"/sites?per_page=100&page=1": `[{"id":"1","name":"good","custom_domain":"Good.example"},{"id":"2","name":"plain","custom_domain":null}]`,
		"/sites?per_page=100&page=2": `[{"id":"3","name":"late","custom_domain":"late.example"},{"id":"4","name":"none","custom_domain":"none.example"},{"id":"5","name":"own","custom_domain":"own.example"}]`,
		"/sites?per_page=100&page=3": `[]`,
		"/sites/1/ssl":               `{"state":"issued","domains":["good.example","www.good.example"],"expires_at":"2099-01-01T00:00:00.000Z"}`,
		"/sites/3/ssl":               `{"state":"issued","domains":["late.example"],"expires_at":"` + soon + `"}`,
		"/sites/5/ssl":               `{"state":"custom","domains":["own.example"],"expires_at":"` + soon + `"}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answer, ok := answers[r.URL.RequestURI()]; ok {
			w.Write([]byte(answer))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := New(srv.URL, "secret")
	c.rest.Every = 0
	got := map[string]integrations.Deployment{}
	if _, err := c.Deployments(context.Background(), nil, func(d integrations.Deployment) error { got[d.ExternalID] = d; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("got %+v", got)
	}
	for id, want := range map[string]integrations.RenewalState{"1": "idle", "3": "failed", "4": "failed", "5": "idle"} {
		if got[id].Renewal.State != want {
			t.Errorf("%s: %+v, want %s", id, got[id].Renewal, want)
		}
	}
	if d := got["1"]; d.Name != "good.example" || len(d.Names) != 2 || len(d.Reported) != 1 || len(d.Reported[0].Names) != 2 || !d.Renewal.Automatic || got["5"].Renewal.Automatic {
		t.Errorf("got %+v", d)
	}
}
