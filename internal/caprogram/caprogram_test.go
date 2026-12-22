package caprogram

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

const answer = `{"bugs":[
{"id":1,"summary":"IdenTrust: Issuance of TLS Certificates with CP/CPS discrepancies","whiteboard":"[ca-compliance] [ov-misissuance] Next update 2026-12-31","component":"CA Certificate Compliance","resolution":"","creation_time":"2026-11-17T10:00:00Z","last_change_time":"2026-12-20T10:00:00Z","cf_last_resolved":null},
{"id":2,"summary":"IdenTrust: Delayed revocation for 1","whiteboard":"[ca-compliance] [leaf-revocation-delay]","component":"CA Certificate Compliance","resolution":"","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-20T10:00:00Z"},
{"id":3,"summary":"HydrantId: Delayed revocation of S/MIME certificates","whiteboard":"[ca-compliance] [leaf-revocation-delay]","component":"CA Certificate Compliance","resolution":"FIXED","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-20T10:00:00Z","cf_last_resolved":"2026-12-01T10:00:00Z"},
{"id":4,"summary":"Netlock: Distrust the roots","whiteboard":"","component":"CA Certificate Root Program","resolution":"FIXED","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-04T10:00:00Z"},
{"id":5,"summary":"Add Example Root","whiteboard":"[ca-verifying]","component":"CA Certificate Root Program","resolution":"","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-04T10:00:00Z"},
{"id":6,"summary":"Example CA: Late reply to a key compromise report","whiteboard":"[ca-compliance] [policy-failure]","component":"CA Certificate Compliance","resolution":"","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-04T10:00:00Z"},
{"id":7,"summary":"Example CA: Compromised private keys of intermediate CAs","whiteboard":"[ca-compliance]","component":"CA Certificate Compliance","resolution":"","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-04T10:00:00Z"},
{"id":8,"summary":"Example CA: The same again","whiteboard":"[ca-compliance]","component":"CA Certificate Compliance","resolution":"DUPLICATE","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-04T10:00:00Z"},
{"id":9,"summary":"Some Auditor: Missed a finding","whiteboard":"[auditor-compliance]","component":"CA Certificate Compliance","resolution":"","creation_time":"2026-11-21T10:00:00Z","last_change_time":"2026-12-04T10:00:00Z"}
]}`

func TestRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/bug" || r.URL.Query().Get("product") != "CA Program" || len(r.URL.Query()["component"]) != 2 {
			t.Errorf("asked %s", r.URL)
		}
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	got, err := Read(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		bug      int
		ca       string
		severity Severity
		open     bool
	}{
		{1, "IdenTrust", High, true}, {2, "IdenTrust", Critical, true}, {3, "IdenTrust", Medium, false},
		{4, "NETLOCK", Critical, false}, {6, "Example CA", Low, true}, {7, "Example CA", Critical, true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.Bug != w.bug || g.CA != w.ca || g.Severity != w.severity || (g.ClosedAt == nil) != w.open {
			t.Errorf("got %+v, want %+v", g, w)
		}
	}
	if !slices.Equal(got[0].Topics, []string{"Wrong OV certificates"}) || got[0].Title != "Issuance of TLS Certificates with CP/CPS discrepancies" {
		t.Errorf("got %+v", got[0])
	}
}

func TestReadRefusesAnEmptyAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"bugs":[]}`) }))
	defer srv.Close()
	if _, err := Read(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("an empty answer was taken for the truth")
	}
}

func TestKnown(t *testing.T) {
	for in, want := range map[string]string{
		"Let's Encrypt E7": "Let's Encrypt", "LetsEncrypt": "Let's Encrypt", "IdenTrust HydrantID Server CA O1": "IdenTrust",
		"DigiCert Inc GeoTrust TLS RSA CA G1": "DigiCert", "Amazon RSA 2048 M02": "Amazon Trust Services", "Google Trust Services WE1": "Google Trust Services",
		"GoogleTrustServices": "Google Trust Services", "Entrust Root": "Entrust", "Cybertrust Japan": "Cybertrust Japan", "Test CA": "",
	} {
		if got := Known(in); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}
