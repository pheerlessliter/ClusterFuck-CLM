package hydrantid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

// The worked examples from the Hawk documentation.
func TestHawkHeader(t *testing.T) {
	const id, key = "dh37fgj492je", "werxhqb98rpaxn39848xrunpaw3489ruxnpa98w4rxn"
	u, _ := url.Parse("http://example.com:8000/resource/1?b=1&a=2")
	for _, tc := range []struct{ method, body, want string }{
		{"GET", "", `mac="6R4rV5iE+NPoym+WwjeHzjAGXUtLNIxmo1vpMofpLAE="`},
		{"POST", "Thank you for flying Hawk", `hash="Yi9LfIIFRtBEPt74PVmbTF/xVAwPn7ub15ePICfgnuY=", ext="some-app-ext-data", mac="aSe1DERmZuRl3pI36/9BdZmnErTw3sNzOOAUlfeKjVw="`},
	} {
		var body []byte
		if tc.body != "" {
			body = []byte(tc.body)
		}
		got := hawkHeader(id, key, tc.method, u, "text/plain", body, 1353832234, "j4h3g2", "some-app-ext-data")
		if !strings.HasSuffix(got, tc.want) {
			t.Errorf("%s: got %s", tc.method, got)
		}
	}
}

func client(t *testing.T, h http.HandlerFunc) *Client {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/api/v2", "id", "key")
	if err != nil {
		t.Fatal(err)
	}
	c.rest.Backoff = time.Millisecond
	return c
}

func TestCertificates(t *testing.T) {
	ca := testcert.NewCA(t)
	pem := testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"a.example"}}))
	future := time.Now().Add(time.Hour).Format(time.RFC3339)
	items := []map[string]any{
		{"id": "new", "revocationStatus": "VALID", "notAfter": future, "pem": pem},
		{"id": "no-pem", "revocationStatus": "VALID", "notAfter": future},
		{"id": "revoked", "revocationStatus": "REVOKED", "notAfter": future, "pem": pem},
		{"id": "known", "revocationStatus": "VALID", "notAfter": future},
		{"id": "ancient", "revocationStatus": "EXPIRED", "notAfter": "2020-01-01T00:00:00.000Z"},
		{"id": "waiting", "revocationStatus": "PENDING"},
		{"id": "broken", "revocationStatus": "VALID", "notAfter": future, "pem": "junk"},
	}
	fetched := []string{}
	busy := true
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fetched = append(fetched, r.URL.Path)
			json.NewEncoder(w).Encode(map[string]any{"pem": pem, "revocationDate": "2026-12-01T10:00:00.000Z"})
			return
		}
		if busy { // the first request fails and is tried again
			busy = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var in struct{ Limit, Offset int }
		json.NewDecoder(r.Body).Decode(&in)
		end := min(in.Offset+3, len(items)) // smaller pages than asked for
		json.NewEncoder(w).Encode(map[string]any{"count": len(items), "items": items[in.Offset:end]})
	})

	got := map[string]integrations.Certificate{}
	skipped, err := c.Certificates(context.Background(), map[string]integrations.Known{"known": {}}, func(x integrations.Certificate) error {
		got[x.ExternalID] = x
		return nil
	})
	if err != nil || skipped != 1 {
		t.Fatalf("skipped %d, error %v", skipped, err)
	}
	if len(got) != 4 || got["new"].X509 == nil || got["no-pem"].X509 == nil || got["known"].X509 != nil {
		t.Fatalf("got %+v", got)
	}
	if r := got["revoked"].RevokedAt; r == nil || r.Day() != 1 {
		t.Errorf("revoked at %v", r)
	}
	if len(fetched) != 2 {
		t.Errorf("fetched %v", fetched)
	}
}

func TestRepeatedPageStops(t *testing.T) {
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"items":[{"id":"x","revocationStatus":"PENDING"}]}`))
	})
	if _, err := c.Certificates(context.Background(), nil, nil); err == nil {
		t.Fatal("want an error")
	}
}

func TestDomains(t *testing.T) {
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`[{"id":"1","domain":"Example.com","status":"VALIDATED","domainValidUntil":"2027-03-01T00:00:00Z","method":"PERSISTENTDNSTXT"},
			{"id":"2","domain":"old.example","status":"EXPIRED","method":"DNS"},{"id":"3","domain":"new.example","status":"PENDING","method":"DNS"}]`))
	})
	got, err := c.Domains(context.Background())
	if err != nil || len(got) != 3 {
		t.Fatal(got, err)
	}
	if got[0].Name != "example.com" || !got[0].Validated || got[0].ValidUntil == nil || got[0].Method != "Persistent DNS record" {
		t.Errorf("got %+v", got[0])
	}
	if got[1].ValidUntil == nil || got[2].ValidUntil != nil {
		t.Errorf("got %+v and %+v", got[1], got[2])
	}
}

func TestRejectedKeyIsNotRetried(t *testing.T) {
	calls := 0
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	})
	if _, err := c.Domains(context.Background()); err == nil || !strings.Contains(err.Error(), "rejected the credentials") || calls != 1 {
		t.Fatalf("%d calls, error %v", calls, err)
	}
}
