package akamai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

// Test data that Akamai publishes with its own client.
func TestAuthorization(t *testing.T) {
	c := credentials{"akab-client-token-xxx-xxxxxxxxxxxxxxxx", "akab-access-token-xxx-xxxxxxxxxxxxxxxx", strings.Repeat("x", 43) + "="}
	for path, want := range map[string]string{
		"/":                        "tL+y4hxyHxgWVD30X3pWnGKHcPzmrIF+LThiAOhMxYU=",
		"/testapi/v1/t1?p1=1&p2=2": "hKDH1UlnQySSHjvIcZpDMbQHihTQ0XyVAKZaApabdeA=",
	} {
		r, _ := http.NewRequest("GET", "https://akaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net"+path, nil)
		got := c.authorization(r, nil, "20140321T19:34:21+0000", "nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
		if !strings.HasSuffix(got, "signature="+want) {
			t.Errorf("%s: got %s", path, got)
		}
	}
	r, _ := http.NewRequest("POST", "https://akaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net/testapi/v1/t3", nil)
	got := c.authorization(r, []byte(strings.Repeat("data", 8)), "20140321T19:34:21+0000", "nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
	if !strings.HasSuffix(got, "signature=hXm4iCxtpN22m4cbZb4lVLW5rhX8Ca82vCFqXzSTPe4=") {
		t.Errorf("POST: got %s", got)
	}
}

func TestSettings(t *testing.T) {
	for host, ok := range map[string]bool{
		"akab-x.luna.akamaiapis.net": true, "https://akab-x.luna.akamaiapis.net/": true,
		"akamaiapis.net.evil.example": false, "evil.example/.akamaiapis.net": false, "evil.example#.akamaiapis.net": false,
		"user@x.akamaiapis.net": false, "x.akamaiapis.net:22": false, "": false,
	} {
		_, err := Kind.Connect(map[string]string{"host": host, "contracts": "ctr_1-ABC, 2-DEF"})
		if (err == nil) != ok {
			t.Errorf("%q: %v", host, err)
		}
	}
	if _, err := Kind.Connect(map[string]string{"host": "x.akamaiapis.net", "contracts": "a&b"}); err == nil {
		t.Error("accepted a bad contract")
	}
}

func TestDeployments(t *testing.T) {
	ca := testcert.NewCA(t)
	fresh := ca.Issue(t, testcert.Options{Names: []string{"fresh.example"}})
	known := ca.Issue(t, testcert.Options{Names: []string{"known.example"}})
	print := func(raw []byte) string { // as Akamai writes it
		sum := sha256.Sum256(raw)
		return strings.TrimSuffix(strings.ToUpper(fmt.Sprintf("% x", sum)), " ")
	}
	colons := func(s string) string { return strings.ReplaceAll(s, " ", ":") }
	pending := func(id string) string {
		return `"pendingChanges":[{"changeType":"renewal","location":"/x/changes/1"},{"changeType":"renewal","location":"/x/changes/` + id + `"}]`
	}
	answers := map[string]string{
		"/cps/v2/enrollments?contractId=1-ABC": `{"enrollments":[
			{"id":"1","ra":"lets-encrypt","csr":{"cn":"Fresh.example"},"networkConfiguration":{"secureNetwork":"enhanced-tls"},"autoRenewalStartTime":"2099-01-01T00:00:00Z","pendingChanges":[]},
			{"id":"2","ra":"third-party","csr":{"cn":"known.example"},"autoRenewalStartTime":null,` + pending("22") + `},
			{"id":"3","ra":"lets-encrypt","csr":{"cn":"new.example"},` + pending("33") + `},
			{"id":"4","ra":"symantec","csr":{"cn":"broken.example"},` + pending("44") + `},
			{"id":"5","ra":"symantec","csr":{"cn":"late.example"},"autoRenewalStartTime":"2020-01-01T00:00:00Z"},
			{"id":"6","ra":"symantec","csr":{"cn":"done.example"},` + pending("66") + `}]}`,
		"/cps/v2/active-certificates?contractId=1-ABC": `{"enrollments":[
			{"id":1,"production":{"primaryCertificate":{"sha256Fingerprint":"` + colons(print(fresh.Leaf.Raw)) + `"},"multiStackedCertificates":[]}},
			{"id":2,"production":{"primaryCertificate":{"sha256Fingerprint":"` + colons(print(known.Leaf.Raw)) + `"}}},
			{"id":3,"production":null}]}`,
		"/cps/v2/enrollments/2/changes/22": `{"statusInfo":{"state":"awaiting-input","description":"Upload it.","error":null}}`,
		"/cps/v2/enrollments/3/changes/33": `{"statusInfo":{"state":"running","description":"Working."}}`,
		"/cps/v2/enrollments/4/changes/44": `{"statusInfo":{"state":"running","description":"Verifying.","error":{"description":"CAA forbids it."}}}`,
	}
	body, _ := json.Marshal(map[string]any{"primaryCertificate": map[string]string{"certificate": testcert.PEM(fresh)},
		"multiStackedCertificates": []map[string]string{{"certificate": "junk"}}})
	answers["/cps/v2/enrollments/1/deployments/production"] = string(body)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, ok := answers[r.URL.RequestURI()]
		if !ok { // enrollment 6's change has just finished
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Accept"), "application/vnd.akamai.cps.") {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Write([]byte(answer))
	}))
	defer srv.Close()
	c, err := New(srv.URL, []string{"ctr_1-ABC", "1-ABC"}, "a", "b", "c")
	if err != nil {
		t.Fatal(err)
	}
	c.rest.Every = 0

	sum := sha256.Sum256(known.Leaf.Raw)
	got := map[string]integrations.Deployment{}
	skipped, err := c.Deployments(context.Background(),
		func(sha string) (bool, error) { return sha == hex.EncodeToString(sum[:]), nil },
		func(d integrations.Deployment) error { got[d.ExternalID] = d; return nil })
	if err != nil || skipped != 1 || len(got) != 6 {
		t.Fatalf("%d deployments, skipped %d, error %v", len(got), skipped, err)
	}
	if d := got["1"]; d.Name != "fresh.example" || len(d.Certificates) != 1 || len(d.Known) != 0 || !strings.Contains(d.Place, "Enhanced TLS") ||
		d.Renewal.StartsAt == nil || d.Renewal.StartsAt.After(time.Now()) != true {
		t.Errorf("got %+v", d)
	}
	if d := got["2"]; len(d.Certificates) != 0 || len(d.Known) != 1 || d.Renewal.Automatic {
		t.Errorf("got %+v", d)
	}
	for id, want := range map[string]integrations.RenewalState{
		"1": "idle", "2": "needs_action", "3": "running", "4": "failed", "5": "failed", "6": "idle",
	} {
		if got[id].Renewal.State != want {
			t.Errorf("%s: %+v, want %s", id, got[id].Renewal, want)
		}
	}
	if got["4"].Renewal.Detail != "Verifying. CAA forbids it." {
		t.Errorf("got %q", got["4"].Renewal.Detail)
	}
}
