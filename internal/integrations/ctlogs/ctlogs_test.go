package ctlogs

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

func TestParse(t *testing.T) {
	got, err := parse("Example.com\n*.other.example., www.example.com; bücher.example\nexample.com notexample.com")
	if want := []string{"example.com", "notexample.com", "other.example", "xn--bcher-kva.example"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", " \n,", "localhost", "com.", "co.uk", "https://example.com", "example.com:443", "a@example.com", "www.*.example.com"} {
		if got, err := parse(bad); err == nil {
			t.Errorf("%q gave %v", bad, got)
		}
	}
}

func TestLogged(t *testing.T) {
	ca := testcert.NewCA(t)
	cert := ca.Issue(t, testcert.Options{Names: []string{"example.com"}}).Leaf
	pre := ca.Precertificate(t, cert)
	page := fmt.Sprintf(`[{"id":"1","revoked":null,"cert_der":%q},
		{"id":"2","revoked":true,"revocation":{"time":"2026-12-01T00:00:00Z"},"cert_der":%q},
		{"id":"3","revoked":false,"cert_der":null}]`,
		base64.StdEncoding.EncodeToString(pre.Raw), base64.StdEncoding.EncodeToString(cert.Raw))
	var asked, key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked, key = r.URL.RawQuery, r.Header.Get("Authorization")
		switch {
		case q.Get("domain") == "busy.example":
			w.Header().Set("Retry-After", "1200")
			w.WriteHeader(http.StatusTooManyRequests)
		case q.Get("domain") == "huge.example":
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"code":"not_allowed_by_plan","message":"Too many certificates"}`))
		case q.Get("after") == "gone":
			w.WriteHeader(http.StatusBadRequest)
		case q.Get("after") == "3":
			w.Write([]byte(`[]`))
		default:
			w.Header().Set("Link", fmt.Sprintf(`<https://api.example/issuances?after=3>; rel="next"; results="%t"`, q.Get("after") == "1"))
			w.Write([]byte(page))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "", nil)
	c.rest.Every = 0
	ctx := context.Background()

	for _, position := range []string{"", "gone"} {
		page, err := c.Logged(ctx, "example.com", position)
		found := page.Found
		if err != nil || page.Next != "3" || page.More || len(found) != 3 {
			t.Fatalf("got %+v, %v", page, err)
		}
		if asked != "domain=example.com&expand=cert_der&expand=revocation&include_subdomains=true" || key != "" {
			t.Errorf("asked %s with %q", asked, key)
		}
		if !found[0].Precertificate || found[0].RevokedAt != nil || found[1].Precertificate || found[1].RevokedAt.Day() != 1 || found[2].X509 != nil {
			t.Errorf("got %+v", found)
		}
	}
	if page, err := c.Logged(ctx, "example.com", "1"); err != nil || !page.More {
		t.Fatalf("got %+v, %v", page, err)
	}
	if page, err := c.Logged(ctx, "example.com", "3"); err != nil || len(page.Found) != 0 || page.Next != "3" || page.More {
		t.Fatalf("got %+v, %v", page, err)
	}
	var busy *integrations.Busy
	if _, err := c.Logged(ctx, "busy.example", ""); !errors.As(err, &busy) || busy.For != 20*time.Minute {
		t.Fatalf("got %v", err)
	}
	if _, err := c.Logged(ctx, "huge.example", ""); err == nil || err.Error() != "Cert Spotter refused: Too many certificates" {
		t.Fatalf("got %v", err)
	}
	c = New(srv.URL, "secret", nil)
	if c.Logged(ctx, "example.com", ""); key != "Bearer secret" {
		t.Errorf("sent %q", key)
	}
}
