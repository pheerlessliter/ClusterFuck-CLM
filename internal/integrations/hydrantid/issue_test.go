package hydrantid

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

const policies = `[
	{"id":"web","name":"Public TLS","type":"DIGICERT","enabled":{"rest":true},"details":{
		"validity":{"required":true,"maxValue":{"years":0,"months":"6","days":0}},
		"dnComponents":[{"tag":"CN","required":true},{"tag":"O","required":true,"defaultValue":"Corp"},{"tag":"OU","label":"Unit","required":true},{"tag":"L"}],
		"subjectAltNames":[{"tag":"DNSNAME"}],
		"customFields":[{"tag":"team","label":"Team","required":true,"values":["a","b"]},{"tag":"note"}],
		"expiryEmails":{"tag":"expiryEmails","label":"Tell","required":true,"defaultValue":"a@corp.example, b@corp.example"}}},
	{"id":"mail","name":"Email","type":"EJBCA","enabled":{"rest":true},"details":{"dnComponents":[],"subjectAltNames":[{"tag":"RFC822NAME"}]}},
	{"id":"off","name":"No API","type":"EJBCA","enabled":{"rest":false},"details":{"dnComponents":[],"subjectAltNames":[{"tag":"DNSNAME"}]}}]`

func TestIssue(t *testing.T) {
	var asked map[string]any
	posts, answer, status := 0, "", http.StatusOK
	c := issuer{client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
			asked = map[string]any{"path": r.URL.Path}
			json.NewDecoder(r.Body).Decode(&asked)
			w.WriteHeader(status)
			w.Write([]byte(answer))
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/api/v2") {
		case "/policies/":
			w.Write([]byte(policies))
		case "/policies/web":
			var all []json.RawMessage
			json.Unmarshal([]byte(policies), &all)
			w.Write(all[0])
		case "/csr/1/status":
			w.Write([]byte(answer))
		case "/certificates/c1/pem":
			if r.URL.RawQuery != "chain=true" {
				t.Errorf("asked for %s", r.URL)
			}
			w.Write([]byte("PEM"))
		default:
			http.NotFound(w, r)
		}
	})}
	ctx := t.Context()

	profiles, err := c.Profiles(ctx)
	want := []integrations.Profile{{ID: "web", Name: "Public TLS", Fields: []integrations.ProfileField{
		{Name: "subject.OU", Label: "Unit", Required: true}, {Name: "custom.team", Label: "Team", Options: []string{"a", "b"}, Required: true}}}}
	if err != nil || !reflect.DeepEqual(profiles, want) {
		t.Fatalf("got %+v, %v", profiles, err)
	}

	order := integrations.Order{Reference: "ref", Profile: "web", Names: []string{strings.Repeat("a", 60) + ".example", "b.example", "10.0.0.1"},
		CSR: "CSR", Fields: map[string]string{"subject.OU": "Web", "custom.team": "a"}}
	answer = `{"id":"1","issuanceStatus":"APPROVAL_REQUIRED"}`
	p, err := c.Request(ctx, order)
	if err != nil || p.ExternalID != "1" || p.State != integrations.ProgressWaiting || !strings.Contains(p.Detail, "approve") {
		t.Fatalf("got %+v, %v", p, err)
	}
	if got := asked; !reflect.DeepEqual(got, map[string]any{
		"path": "/api/v2/csr/", "policy": "web", "csr": "CSR", "comment": "ref",
		"dnComponents":    map[string]any{"CN": "b.example", "O": "Corp", "OU": []any{"Web"}},
		"subjectAltNames": map[string]any{"DNSNAME": []any{order.Names[0], "b.example"}, "IPADDRESS": []any{"10.0.0.1"}},
		"customFields":    map[string]any{"team": "a"},
		"expiryEmails":    []any{"a@corp.example", "b@corp.example"},
		"validity":        map[string]any{"months": 6.0},
	}) {
		t.Fatalf("asked for %+v", got)
	}

	if _, err = c.Request(ctx, integrations.Order{Replaces: "c0", CSR: "CSR"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, map[string]any{"path": "/api/v2/certificates/c0/renew", "csr": "CSR", "reuseCsr": false}) {
		t.Fatalf("asked for %+v", asked)
	}

	// A refusal is certain, and says why. A server error is not, and must not be repeated.
	var unsure *integrations.Unsure
	answer, status, posts = `{"message":"The domain is not validated"}`, http.StatusUnprocessableEntity, 0
	if _, err = c.Request(ctx, order); err == nil || errors.As(err, &unsure) || !strings.Contains(err.Error(), "not validated") {
		t.Fatalf("got %v", err)
	}
	status = http.StatusBadGateway
	if _, err = c.Request(ctx, order); !errors.As(err, &unsure) || posts != 2 {
		t.Fatalf("asked %d times, got %v", posts, err)
	}
	status, answer = http.StatusOK, "<html>"
	if _, err = c.Request(ctx, order); !errors.As(err, &unsure) {
		t.Fatalf("got %v", err)
	}

	for _, tc := range []struct {
		answer string
		state  integrations.ProgressState
		detail string
	}{
		{`{"id":"1","issuanceStatus":"IN_PROCESS"}`, integrations.ProgressWaiting, ""},
		{`{"id":"1","issuanceStatus":"ISSUED"}`, integrations.ProgressWaiting, ""},
		{`{"id":"1","issuanceStatus":"FAILED","issuanceStatusDetails":{"message":"No CAA"}}`, integrations.ProgressFailed, "No CAA"},
		{`{"id":"1","issuanceStatus":"REJECTED"}`, integrations.ProgressFailed, "rejected"},
		{`{"id":"1","issuanceStatus":"ISSUED","certificateId":"c1"}`, integrations.ProgressIssued, ""},
	} {
		answer = tc.answer
		p, err := c.Progress(ctx, "1")
		if err != nil || p.State != tc.state || !strings.Contains(p.Detail, tc.detail) || (p.PEM == "PEM") != (tc.state == integrations.ProgressIssued) {
			t.Errorf("%s: got %+v, %v", tc.answer, p, err)
		}
	}
	answer = `{"id":"1","issuanceStatus":"ISSUED","certificateId":"gone"}`
	if _, err := c.Progress(ctx, "1"); err == nil {
		t.Error("want an error")
	}
}

func TestIssuingIsOffAtFirst(t *testing.T) {
	for value, want := range map[string]bool{"": false, "off": false, "on": true} {
		c, err := Kind.Connect(map[string]string{"environment": "staging", "issuing": value})
		if _, ok := c.(integrations.Issuer); err != nil || ok != want {
			t.Errorf("%q: got %v, %v", value, ok, err)
		}
	}
}
