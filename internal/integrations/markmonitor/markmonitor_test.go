package markmonitor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// serve answers with these pages of zones, and returns a client for it.
func serve(t *testing.T, password string, pages ...string) *Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "key" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/auth/v1/auth/authenticate" {
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["username"] != "reader" || in["password"] != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write([]byte(`{"token":"jwt","expiresIn":5400}`))
			return
		}
		if r.Method != "GET" || r.URL.Path != "/dns/v1/zone" || r.Header.Get("Authorization") != "Bearer jwt" {
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
		for i, page := range pages {
			if r.URL.RawQuery == "page="+string(rune('0'+i))+"&size=500" {
				w.Write([]byte(page))
				return
			}
		}
		t.Errorf("asked for %s", r.URL)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "reader", password, "key")
}

func TestZones(t *testing.T) {
	const (
		one = `{"resourceId":"1","name":"Shop.example.","type":"PREMIUM","template":false,"nameServers":["ns1.markmonitor.com"]}`
		two = `{"resourceId":"2","name":"old.example","type":"STANDARD","template":null}`
		tpl = `{"resourceId":"3","name":"parked","template":true}`
	)
	want := []integrations.Zone{
		{ExternalID: "1", Name: "shop.example", Nameservers: []string{"ns1.markmonitor.com"}, Provider: "MarkMonitor"},
		{ExternalID: "2", Name: "old.example", Provider: "MarkMonitor"},
	}
	for name, pages := range map[string][]string{
		"says how many pages": {
			`{"content":[` + one + `],"page":{"number":0,"totalPages":2}}`,
			`{"content":[` + two + `,` + tpl + `],"page":{"number":1,"totalPages":2}}`,
		},
		"ends with an empty page": {`{"content":[` + one + `,` + tpl + `]}`, `{"content":[` + two + `]}`, `{"content":[]}`},
		"repeats the last page":   {`{"content":[` + one + `,` + two + `]}`, `{"content":[` + one + `,` + two + `]}`},
	} {
		got, err := serve(t, "secret", pages...).Zones(t.Context())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v: %v", name, got, err)
		}
	}
	if got, err := serve(t, "secret", `{"content":[],"page":{"totalPages":0}}`).Zones(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("no zones: got %+v: %v", got, err)
	}
}

func TestProblems(t *testing.T) {
	for want, c := range map[string]*Client{
		"rejected the credentials": serve(t, "wrong"),
		"no list of zones":         serve(t, "secret", `{"zones":[]}`),
		"without its ID or name":   serve(t, "secret", `{"content":[{"id":1,"zoneName":"a.example"}]}`),
	} {
		if got, err := c.Zones(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %+v: %v", want, got, err)
		}
	}
}
