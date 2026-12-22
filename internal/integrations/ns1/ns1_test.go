package ns1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

func TestZones(t *testing.T) {
	for name, last := range map[string]string{
		"empty last page":  `[]`,
		"after is ignored": `[{"id":"1","zone":"A.example","dns_servers":["dns1.p01.nsone.net"]}]`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Header.Get("X-NSONE-Key") != "secret":
				w.WriteHeader(http.StatusUnauthorized)
			case r.URL.RequestURI() == "/zones?limit=1000":
				w.Write([]byte(`[{"id":"1","zone":"A.example","dns_servers":["dns1.p01.nsone.net","dns2.p01.nsone.net"]}]`))
			case r.URL.RequestURI() == "/zones?limit=1000&after=A.example":
				w.Write([]byte(`[{"id":"2","zone":"b.example","dns_servers":["ns.vanity.example"]}]`))
			default:
				w.Write([]byte(last))
			}
		}))
		defer srv.Close()
		c := New(srv.URL, "secret")
		c.rest.Every = 0
		zones, err := c.Zones(t.Context())
		if err != nil || len(zones) != 2 || zones[0].Name != "a.example" || !slices.Equal(zones[1].Nameservers, []string{"ns.vanity.example"}) {
			t.Errorf("%s: got %+v: %v", name, zones, err)
		}
		if _, err := New(srv.URL, "wrong").Zones(t.Context()); err == nil {
			t.Error("want an error for a wrong key")
		}
	}
}

// fakeZone holds the TXT record of one name, as NS1 does.
type fakeZone struct {
	t      *testing.T
	answer string // the answers as JSON, or empty if there is no record
	calls  []string
}

func (f *fakeZone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/zones/shop.example/_acme-challenge.shop.example/TXT" {
		f.t.Errorf("asked for %s", r.URL.Path)
	}
	var in map[string]json.RawMessage
	json.NewDecoder(r.Body).Decode(&in)
	f.calls = append(f.calls, r.Method)
	switch {
	case r.Method == "PUT" && f.answer == "":
		if string(in["zone"]) != `"shop.example"` || string(in["domain"]) != `"_acme-challenge.shop.example"` || string(in["type"]) != `"TXT"` {
			f.t.Errorf("created %s", in)
		}
		f.answer = string(in["answers"])
	case r.Method == "POST" && f.answer != "":
		f.answer = string(in["answers"])
	case r.Method == "DELETE" && f.answer != "":
		f.answer = ""
		w.Write([]byte(`{}`))
		return
	case r.Method != "GET":
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if f.answer == "" {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"record not found"}`))
		return
	}
	w.Write([]byte(`{"answers":` + f.answer + `}`))
}

func TestRecords(t *testing.T) {
	f := &fakeZone{t: t}
	srv := httptest.NewServer(f)
	defer srv.Close()
	w := Writer{New(srv.URL, "secret")}
	w.rest.Every = 0
	z := integrations.Zone{Name: "shop.example"}
	add, remove := w.AddTXT, w.RemoveTXT
	const other = `{"answer":["theirs"],"meta":{"up":true}}`
	for i, step := range []struct {
		do     func(context.Context, integrations.Zone, string, string) error
		value  string
		before string // if set, what someone else left there
		want   string
		calls  string
	}{
		{add, "one", "", `[{"answer":["one"]}]`, "GET PUT"},
		{add, "one", "", `[{"answer":["one"]}]`, "GET"},
		{add, "two", "", `[{"answer":["one"]},{"answer":["two"]}]`, "GET POST"},
		{remove, "one", "", `[{"answer":["two"]}]`, "GET POST"},
		{remove, "one", "", `[{"answer":["two"]}]`, "GET"},
		{remove, "two", "", ``, "GET DELETE"},
		{remove, "two", "", ``, "GET"},
		{add, "one", "[" + other + "]", "[" + other + `,{"answer":["one"]}]`, "GET POST"},
		{remove, "one", "", "[" + other + "]", "GET POST"},
	} {
		f.calls = nil
		if step.before != "" {
			f.answer = step.before
		}
		err := step.do(t.Context(), z, "_acme-challenge.shop.example", step.value)
		if err != nil || f.answer != step.want || strings.Join(f.calls, " ") != step.calls {
			t.Errorf("step %d: got %s after %v: %v", i, f.answer, f.calls, err)
		}
	}
}
