package ns1

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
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
