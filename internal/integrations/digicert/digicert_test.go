package digicert

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

type obj = map[string]any

// fake answers GET with what is in answers, by path and query. POST is kept.
type fake struct {
	t       *testing.T
	answers map[string]any
	gets    []string
	posts   []obj
	path    string
	status  int
	reply   any
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-DC-DEVKEY") != "secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == "POST" {
		var in obj
		json.NewDecoder(r.Body).Decode(&in)
		f.posts, f.path = append(f.posts, in), r.URL.Path
		w.WriteHeader(f.status)
		json.NewEncoder(w).Encode(f.reply)
		return
	}
	uri := r.URL.RequestURI()
	f.gets = append(f.gets, uri)
	switch a := f.answers[uri].(type) {
	case nil:
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"errors":[{"code":"not_found","message":"Nothing here"}]}`)
	case int:
		w.WriteHeader(a)
	case string:
		io.WriteString(w, a)
	default:
		json.NewEncoder(w).Encode(a)
	}
}

func client(t *testing.T) (*fake, *Client) {
	f := &fake{t: t, answers: map[string]any{}, status: http.StatusCreated}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "secret")
	c.rest.Every, c.rest.Backoff = 0, time.Millisecond
	return f, c
}

func date(days int) string { return time.Now().AddDate(0, 0, days).Format(time.DateOnly) }

const orders = "/order/certificate?sort=order_id&limit=1000&offset="

func TestCertificates(t *testing.T) {
	f, c := client(t)
	ca := testcert.NewCA(t)
	pem := testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"a.example"}}))
	order := func(id int, status string, cert any, more obj) obj {
		o := obj{"id": id, "status": status, "certificate": cert, "product": obj{"type": "ssl_certificate"}}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	cert := func(id, days int) obj { return obj{"id": id, "valid_till": date(days)} }
	f.answers[orders+"0"] = obj{"orders": []obj{
		order(1, "issued", cert(10, 50), nil),
		order(2, "issued", cert(20, 50), obj{"has_duplicates": true, "has_reissues": true}),
		order(3, "revoked", cert(30, 50), nil),
		order(4, "pending", []any{}, nil), // DigiCert's way to write nothing
		order(5, "issued", cert(50, 50), obj{"product": obj{"type": "code_signing_certificate"}}),
		order(6, "issued", cert(60, -400), obj{"has_duplicates": true}),
		order(7, "issued", cert(70, 50), nil),
		order(8, "issued", cert(80, 50), nil),
	}}
	f.answers[orders+"8"] = obj{"orders": []obj{}}
	f.answers["/order/certificate/2/duplicate"] = obj{"certificates": []obj{{"id": 21, "status": "approved", "valid_till": date(50)}, {"id": 22, "status": "rejected"}}}
	f.answers["/order/certificate/2/reissue"] = obj{"certificates": []obj{{"id": 20, "status": "issued", "valid_till": date(50)}, {"id": 23, "status": "issued", "valid_till": date(-90)}}}
	for _, id := range []int{10, 20, 21, 30} {
		f.answers[fmt.Sprintf("/certificate/%d/download/format/pem_noroot", id)] = ca.PEM() + pem
	}
	f.answers["/certificate/80/download/format/pem_noroot"] = "junk"

	got := map[string]integrations.Certificate{}
	skipped, err := c.Certificates(t.Context(), map[string]integrations.Known{"7/70": {}}, func(c integrations.Certificate) error {
		got[c.ExternalID] = c
		return nil
	})
	if err != nil || skipped != 1 || len(got) != 5 {
		t.Fatalf("got %v, skipped %d: %v", got, skipped, err)
	}
	for _, id := range []string{"1/10", "2/20", "2/21", "3/30"} {
		if c := got[id]; c.X509 == nil || c.X509.DNSNames[0] != "a.example" || (c.RevokedAt != nil) != (id == "3/30") {
			t.Errorf("%s: got %+v", id, c)
		}
	}
	if c, ok := got["7/70"]; !ok || c.X509 != nil {
		t.Errorf("a known one was downloaded again: %+v", c)
	}

	if _, err := New(c.rest.Base, "wrong").Certificates(t.Context(), nil, nil); err == nil {
		t.Error("want an error for a wrong key")
	}
}

func TestDomains(t *testing.T) {
	f, c := client(t)
	path := "/domain?filters%5Bstatus%5D=active&include_dcv_expiration_time=true&limit=1000&offset="
	f.answers[path+"0&sort=id"] = `{"domains":[
		{"id":1,"name":"Shop.example","dcv_method":"email","dcv_approval_method":"dns-txt-token","dcv_expiration":{"ov":"2027-03-01T10:00:00+00:00","ev":"2027-02-01T10:00:00+00:00"}},
		{"id":2,"name":"new.example","dcv_method":"email","dcv_expiration":[]}]}`
	f.answers[path+"2&sort=id"] = `{"domains":[]}`
	got, err := c.Domains(t.Context())
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v: %v", got, err)
	}
	if d := got[0]; d.Name != "shop.example" || !d.Validated || d.Method != "DNS record" || d.ValidUntil.UTC().Format(time.DateOnly) != "2027-03-01" {
		t.Errorf("got %+v", d)
	}
	if d := got[1]; d.Validated || d.ValidUntil != nil || d.Method != "Email" {
		t.Errorf("got %+v", d)
	}
}

func csr(t *testing.T, names ...string) string {
	r, _, err := certs.NewRequest(names, certs.KeyTypes[0])
	if err != nil {
		t.Fatal(err)
	}
	return r.PEM
}

func TestNewOrder(t *testing.T) {
	f, c := client(t)
	ca := issuer{c, false}
	f.answers["/product"] = `{"products":[
		{"name_id":"ssl_basic","name":"Basic OV","type":"ssl_certificate","allowed_order_validity_years":[1,2]},
		{"name_id":"ssl_dv_geotrust","name":"DV","type":"dv_ssl_certificate"},
		{"name_id":"code_signing","name":"Code","type":"code_signing_certificate"}]}`
	f.answers["/organization?filters%5Bstatus%5D=active&sort=name&limit=1000&offset=0"] = `{"organizations":[{"id":7,"name":"Corp (Web)"}]}`
	f.answers["/account/metadata"] = `{"metadata":[{"id":12,"label":"Cost centre","is_required":true,"is_active":true},{"id":13,"label":"Note","is_active":true}]}`
	want := []integrations.Profile{{ID: "ssl_basic", Name: "Basic OV", Fields: []integrations.ProfileField{
		{Name: "organization", Label: "Organization", Options: []string{"Corp (Web) (7)"}, Required: true},
		{Name: "years", Label: "Years to order", Options: []string{"1", "2"}, Required: true},
		{Name: "custom.12", Label: "Cost centre", Required: true}}}}
	if got, err := ca.Profiles(t.Context()); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v: %v", got, err)
	}
	for _, none := range []any{`[]`, `{}`, http.StatusForbidden} {
		f.answers["/account/metadata"] = none
		if got, err := ca.Profiles(t.Context()); err != nil || len(got[0].Fields) != 2 {
			t.Errorf("%v: got %+v: %v", none, got, err)
		}
	}

	o := integrations.Order{Reference: "ref", Profile: "ssl_basic", CSR: csr(t, "a.example", "b.example"),
		Fields: map[string]string{"organization": "Corp (Web) (7)", "years": "2", "custom.12": "42"}}
	f.reply = obj{"id": 99}
	p, err := ca.Request(t.Context(), o)
	if err != nil || p.ExternalID != "99" || p.State != integrations.ProgressWaiting || f.path != "/order/certificate/ssl_basic" {
		t.Fatalf("got %+v at %s: %v", p, f.path, err)
	}
	if got := f.posts[0]; !reflect.DeepEqual(got, obj{
		"certificate":  obj{"common_name": "a.example", "dns_names": []any{"b.example"}, "csr": o.CSR, "signature_hash": "sha256"},
		"organization": obj{"id": 7.0}, "order_validity": obj{"years": 2.0}, "custom_fields": []any{obj{"metadata_id": 12.0, "value": "42"}},
		"comments": "ref", "alternative_order_id": "ref", "skip_approval": false,
	}) {
		t.Errorf("sent %+v", got)
	}

	// A refusal is final, anything unclear is not.
	var unsure *integrations.Unsure
	f.status, f.reply = 400, obj{"errors": []obj{{"code": "insufficient_subscription", "message": "Not in your subscription"}}}
	if _, err := ca.Request(t.Context(), o); err == nil || errors.As(err, &unsure) || !strings.Contains(err.Error(), "Not in your subscription") {
		t.Errorf("got %v", err)
	}
	f.status = 502
	if _, err := ca.Request(t.Context(), o); !errors.As(err, &unsure) {
		t.Errorf("got %v", err)
	}
	if len(f.posts) != 3 {
		t.Errorf("ordered %d times", len(f.posts))
	}
}

func TestRenewal(t *testing.T) {
	f, c := client(t)
	ca := issuer{c, true}
	old := obj{"status": "issued", "order_valid_till": date(60), "product": obj{"name_id": "ssl_plus"}, "organization": obj{"id": 7}, "container": obj{"id": 3},
		"order_validity": obj{"years": 1}, "custom_fields": []obj{{"metadata_id": 12, "label": "Cost", "value": "42"}},
		"certificate": obj{"id": 10, "common_name": "A.example", "dns_names": []string{"a.example", "b.example"}, "server_platform": obj{"id": 45}}}
	f.answers["/order/certificate/1"] = old
	o := integrations.Order{Reference: "ref", Replaces: "1/10", CSR: csr(t, "a.example", "b.example")}

	// The order is about to end, so this makes another one like it.
	f.reply = obj{"id": 2}
	p, err := ca.Request(t.Context(), o)
	if err != nil || p.ExternalID != "2" || f.path != "/order/certificate/ssl_plus" {
		t.Fatalf("got %+v at %s: %v", p, f.path, err)
	}
	sent := f.posts[0]
	delete(sent, "certificate")
	if !reflect.DeepEqual(sent, obj{"renewal_of_order_id": 1.0, "organization": obj{"id": 7.0}, "container": obj{"id": 3.0}, "order_validity": obj{"years": 1.0},
		"custom_fields": []any{obj{"metadata_id": 12.0, "value": "42"}}, "comments": "ref", "alternative_order_id": "ref", "skip_approval": true}) {
		t.Errorf("sent %+v", sent)
	}

	// The order has time left, so it gives another certificate.
	old["order_valid_till"] = date(200)
	f.reply = obj{"id": 1, "requests": []obj{{"id": 500, "status": "pending"}}}
	p, err = ca.Request(t.Context(), o)
	if err != nil || p.ExternalID != "1/10/500" || f.path != "/order/certificate/1/reissue" {
		t.Fatalf("got %+v at %s: %v", p, f.path, err)
	}
	if got := f.posts[1]["certificate"].(obj)["server_platform"]; !reflect.DeepEqual(got, obj{"id": 45.0}) {
		t.Errorf("sent %v", got)
	}
	// Other names would make DigiCert revoke the certificate in use.
	o.CSR = csr(t, "a.example")
	if _, err := ca.Request(t.Context(), o); err == nil || len(f.posts) != 2 {
		t.Errorf("got %v after %d orders", err, len(f.posts))
	}
	old["status"] = "revoked"
	if _, err := ca.Request(t.Context(), o); err != nil || f.path != "/order/certificate/ssl_plus" || f.posts[2]["renewal_of_order_id"] != nil {
		t.Errorf("sent %+v to %s: %v", f.posts[2], f.path, err)
	}
}

func TestProgress(t *testing.T) {
	f, c := client(t)
	ca := issuer{c, false}
	f.answers["/certificate/11/download/format/pem_noroot"] = "PEM"
	request := func(id int, status string) []obj {
		return []obj{{"id": 499, "status": "rejected"}, {"id": id, "status": status}}
	}
	for i, tc := range []struct {
		id     string
		order  obj
		state  integrations.ProgressState
		detail string
	}{
		{"1", obj{"status": "needs_approval"}, integrations.ProgressWaiting, "approve it in DigiCert"},
		{"1", obj{"status": "pending"}, integrations.ProgressWaiting, "still checking"},
		{"1", obj{"status": "rejected"}, integrations.ProgressFailed, "turned the request down"},
		{"1", obj{"status": "canceled"}, integrations.ProgressFailed, "is canceled"},
		{"1", obj{"status": "issued", "certificate": obj{"id": 11}}, integrations.ProgressIssued, ""},
		// These are reissues, so the certificate from before is no answer.
		{"1/10", obj{"status": "issued", "certificate": obj{"id": 10}, "requests": request(500, "approved")}, integrations.ProgressWaiting, "still checking"},
		{"1/10", obj{"status": "issued", "certificate": obj{"id": 11}}, integrations.ProgressIssued, ""},
		{"1/10/500", obj{"status": "issued", "certificate": obj{"id": 10}, "requests": request(500, "pending")}, integrations.ProgressWaiting, "approve it in DigiCert"},
		{"1/10/500", obj{"status": "issued", "certificate": obj{"id": 10}, "requests": request(500, "rejected")}, integrations.ProgressFailed, "turned the request down"},
	} {
		f.answers["/order/certificate/1"] = tc.order
		p, err := ca.Progress(t.Context(), tc.id)
		if err != nil || p.State != tc.state || !strings.Contains(p.Detail, tc.detail) || p.ExternalID != tc.id {
			t.Errorf("%d: got %+v: %v", i, p, err)
		}
		if p.State == integrations.ProgressIssued && (p.CertificateID != "1/11" || p.PEM != "PEM") {
			t.Errorf("%d: got %+v", i, p)
		}
	}
	if !slices.Contains(f.gets, "/order/certificate/1") {
		t.Error("it did not ask")
	}
}
