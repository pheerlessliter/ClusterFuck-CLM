package cloudflare

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

func TestZones(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"result":[
			{"id":"z1","name":"A.example","status":"active","type":"full","account":{"name":"Web"},"name_servers":["ada.ns.cloudflare.com"],"vanity_name_servers":["ns1.a.example"]},
			{"id":"z2","name":"b.example","status":"active","type":"partial","account":{"name":"Web"}},
			{"id":"z3","name":"c.example","status":"pending","type":"full","name_servers":["ada.ns.cloudflare.com"]}],"result_info":{"total_pages":1}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "secret")
	c.rest.Every = 0
	got, err := DNS{c}.Zones(t.Context())
	want := []integrations.Zone{{ExternalID: "z1", Name: "a.example", Place: "Web", Nameservers: []string{"ada.ns.cloudflare.com", "ns1.a.example"}},
		{ExternalID: "z3", Name: "c.example", Nameservers: []string{"ada.ns.cloudflare.com"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v: %v", got, err)
	}
}

func TestRecords(t *testing.T) {
	const name = "_acme-challenge.shop.example"
	records := []record{{ID: "theirs", Type: "TXT", Name: name, Content: "theirs"}}
	var calls []string
	made := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method)
		id, one := strings.CutPrefix(r.URL.Path, "/zones/z1/dns_records/")
		switch {
		case r.Method == "GET" && r.URL.Path == "/zones/z1/dns_records" && r.URL.Query().Get("type") == "TXT" && r.URL.Query().Get("name.exact") == name:
			json.NewEncoder(w).Encode(map[string]any{"result": records, "result_info": map[string]int{"total_pages": 1}})
		case r.Method == "POST" && r.URL.Path == "/zones/z1/dns_records":
			var in record
			json.NewDecoder(r.Body).Decode(&in)
			made++
			in.ID = fmt.Sprint(made)
			records = append(records, in)
			w.Write([]byte(`{}`))
		case r.Method == "DELETE" && one:
			for i, x := range records {
				if x.ID == id {
					records = append(records[:i:i], records[i+1:]...)
					break
				}
			}
			w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "secret")
	c.rest.Every = 0
	w, z := Writer{DNS{c}}, integrations.Zone{ExternalID: "z1", Name: "shop.example"}
	for i, step := range []struct {
		add         bool
		value       string
		want, calls string
	}{
		{true, "one", `theirs "one"`, "GET POST"},
		{true, "one", `theirs "one"`, "GET"},
		{true, "two", `theirs "one" "two"`, "GET POST"},
		{false, "one", `theirs "two"`, "GET DELETE"},
		{false, "one", `theirs "two"`, "GET"},
		{true, "theirs", `theirs "two"`, "GET"},
	} {
		calls = nil
		do := w.RemoveTXT
		if step.add {
			do = w.AddTXT
		}
		err := do(t.Context(), z, name, step.value)
		var left []string
		for _, r := range records {
			left = append(left, r.Content)
		}
		if err != nil || strings.Join(left, " ") != step.want || strings.Join(calls, " ") != step.calls {
			t.Errorf("step %d: got %v after %v: %v", i, left, calls, err)
		}
	}
}
