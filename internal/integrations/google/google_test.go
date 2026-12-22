package google

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

type obj = map[string]any

const day = 24 * time.Hour

// fakeGoogle answers for all the APIs on one address. A path that it does not
// know is an empty list.
type fakeGoogle struct {
	t       *testing.T
	url     string
	key     string
	mu      sync.Mutex
	answers map[string]any // by path, with the page token if there is one
	refused map[string]any
	calls   map[string]int
}

func newFake(t *testing.T) *fakeGoogle {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	key, _ := json.Marshal(obj{
		"type": "service_account", "client_email": "clm@home.iam.gserviceaccount.com", "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":   "https://elsewhere.example/token",
	})
	f := &fakeGoogle{t: t, key: string(key), answers: map[string]any{}, refused: map[string]any{}, calls: map[string]int{}}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	f.url = server.URL
	return f
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path
	if token := r.URL.Query().Get("pageToken"); token != "" {
		path += "?" + token
	}
	f.calls[path]++
	if path == "/token" {
		if f.refused[path] != nil {
			w.WriteHeader(http.StatusBadRequest)
		}
		json.NewEncoder(w).Encode(obj{"access_token": "t1", "token_type": "Bearer", "expires_in": 3600})
		return
	}
	if r.Header.Get("Authorization") != "Bearer t1" || r.Method != http.MethodGet {
		f.t.Errorf("%s %s with %q", r.Method, path, r.Header.Get("Authorization"))
	}
	if e := f.refused[path]; e != nil {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(obj{"error": e})
		return
	}
	answer := f.answers[path]
	if answer == nil {
		answer = obj{}
	}
	json.NewEncoder(w).Encode(answer)
}

func (f *fakeGoogle) client(projects string) *Client {
	c, err := New(map[string]string{"projects": projects, "key": f.key})
	if err != nil {
		f.t.Fatal(err)
	}
	c.tokenURL, c.resourcesURL, c.managerURL, c.computeURL, c.every = f.url+"/token", f.url, f.url, f.url, 0
	return c
}

func (f *fakeGoogle) read(projects string) (map[string]integrations.Deployment, int, error) {
	got := map[string]integrations.Deployment{}
	skipped, err := f.client(projects).Deployments(context.Background(), nil, func(d integrations.Deployment) error {
		got[d.ExternalID] = d
		return nil
	})
	return got, skipped, err
}

// project makes a project visible, with a number that ends in n.
func (f *fakeGoogle) project(id, name string, n int) obj {
	p := obj{"name": fmt.Sprintf("projects/10%d", n), "projectId": id, "displayName": name, "state": "ACTIVE"}
	f.answers["/projects/"+id] = p
	return p
}

func off(service, consumer string) obj {
	return obj{"code": 403, "message": service + " has not been used in project " + consumer + " before or it is disabled.", "status": "PERMISSION_DENIED",
		"details": []obj{{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "SERVICE_DISABLED", "metadata": obj{"consumer": consumer}}}}
}

const compute = "https://www.googleapis.com/compute/v1/projects/shop-prod/"

func TestCompute(t *testing.T) {
	f, ca := newFake(t), testcert.NewCA(t)
	f.project("shop-prod", "Shop", 1)
	cert := func(name, where, kind string, ends time.Duration, managed obj) obj {
		out := obj{"name": name, "selfLink": compute + where + "/sslCertificates/" + name, "type": kind, "managed": managed}
		if ends != 0 {
			c := ca.Issue(t, testcert.Options{Names: []string{name + ".example"}, NotBefore: time.Now().Add(ends - 90*day), NotAfter: time.Now().Add(ends)})
			out["certificate"], out["expireTime"] = testcert.PEM(c)+ca.PEM(), c.Leaf.NotAfter
			out["subjectAlternativeNames"] = []string{name + ".Example"}
		}
		return out
	}
	broken := cert("broken", "global", "SELF_MANAGED", 0, nil)
	broken["certificate"], broken["subjectAlternativeNames"] = "nonsense", []string{"broken.example"}
	f.answers["/projects/shop-prod/aggregated/sslCertificates"] = obj{"nextPageToken": "p2", "items": obj{
		"global": obj{"sslCertificates": []obj{
			cert("uploaded", "global", "SELF_MANAGED", 5*day, nil),
			cert("good", "global", "MANAGED", 40*day, obj{"status": "ACTIVE", "domainStatus": obj{"good.example": "ACTIVE"}}),
			cert("flicker", "global", "MANAGED", 40*day, obj{"status": "PROVISIONING_FAILED"}),
			cert("late", "global", "MANAGED", 14*day, obj{"status": "ACTIVE"}),
			cert("ended", "global", "SELF_MANAGED", -day, nil),
			cert("shadowed", "global", "SELF_MANAGED", 50*day, nil),
			cert("spare", "global", "SELF_MANAGED", 50*day, nil),
			broken,
		}},
		"regions/europe-west1": obj{"warning": obj{"code": "NO_RESULTS_ON_PAGE"}},
	}}
	f.answers["/projects/shop-prod/aggregated/sslCertificates?p2"] = obj{"items": obj{
		"regions/us-east1": obj{"sslCertificates": []obj{
			cert("renewal", "regions/us-east1", "MANAGED", 20*day, obj{"status": "RENEWAL_FAILED", "domainStatus": obj{"a.example": "FAILED_CAA_FORBIDDEN", "b.example": "FAILED_NOT_VISIBLE", "c.example": "ACTIVE"}}),
			cert("new", "regions/us-east1", "MANAGED", 0, obj{"status": "PROVISIONING", "domains": []string{"new.example"}, "domainStatus": obj{"new.example": "FAILED_NOT_VISIBLE"}}),
			cert("fresh", "regions/us-east1", "MANAGED", 0, obj{"status": "PROVISIONING", "domains": []string{"fresh.example"}, "domainStatus": obj{"fresh.example": "PROVISIONING"}}),
			cert("dead", "regions/us-east1", "MANAGED", 0, obj{"status": "PROVISIONING_FAILED_PERMANENTLY", "domains": []string{"dead.example"}}),
			cert("deadused", "regions/us-east1", "MANAGED", 0, obj{"status": "PROVISIONING_FAILED_PERMANENTLY", "domains": []string{"deadused.example"}}),
		}},
	}}
	link := func(where string, names ...string) (out []string) {
		for _, n := range names {
			out = append(out, strings.Replace(compute, "www.googleapis.com/compute", "compute.googleapis.com/compute", 1)+where+"/sslCertificates/"+n)
		}
		return out
	}
	f.answers["/projects/shop-prod/aggregated/targetHttpsProxies"] = obj{"items": obj{
		"global": obj{"targetHttpsProxies": []obj{
			{"name": "p1", "selfLink": compute + "global/targetHttpsProxies/p1", "urlMap": compute + "global/urlMaps/web", "sslCertificates": link("global", "uploaded", "good", "flicker", "late")},
			{"name": "p2", "selfLink": compute + "global/targetHttpsProxies/p2", "urlMap": compute + "global/urlMaps/old", "sslCertificates": link("global", "spare")},
			{"name": "p3", "selfLink": compute + "global/targetHttpsProxies/p3", "urlMap": compute + "global/urlMaps/mapped", "sslCertificates": link("global", "shadowed"), "certificateMap": "//certificatemanager.googleapis.com/projects/shop-prod/locations/global/certificateMaps/m"},
		}},
		"regions/us-east1": obj{"targetHttpsProxies": []obj{
			// The same name as a global certificate, but not the same one.
			{"name": "p1", "selfLink": compute + "regions/us-east1/targetHttpsProxies/p1", "urlMap": compute + "regions/us-east1/urlMaps/east", "sslCertificates": link("regions/us-east1", "renewal", "new", "fresh", "deadused", "good")},
		}},
	}}
	f.answers["/projects/shop-prod/global/targetSslProxies"] = obj{"items": []obj{
		{"name": "s1", "selfLink": compute + "global/targetSslProxies/s1", "service": compute + "global/backendServices/mail", "sslCertificates": link("global", "uploaded", "broken")},
	}}
	f.answers["/projects/shop-prod/aggregated/forwardingRules"] = obj{"items": obj{
		"global": obj{"forwardingRules": []obj{
			{"target": compute + "global/targetHttpsProxies/p1", "IPAddress": "203.0.113.7"},
			{"target": compute + "global/targetHttpsProxies/p1", "IPAddress": "2001:db8::7"},
			{"target": compute + "global/targetHttpsProxies/p3", "IPAddress": "203.0.113.9"},
			{"target": compute + "global/targetSslProxies/s1", "IPAddress": "203.0.113.8"},
		}},
		"regions/us-east1": obj{"forwardingRules": []obj{{"target": compute + "regions/us-east1/targetHttpsProxies/p1", "IPAddress": "10.0.0.4"}}},
	}}
	f.refused["/projects/shop-prod/locations/-/certificates"] = off("Certificate Manager API", "projects/101")

	got, skipped, err := f.read("shop-prod")
	if err != nil || skipped != 1 {
		t.Fatalf("skipped %d, %v", skipped, err)
	}
	const web, east = ": load balancer web (203.0.113.7 and 1 more)", ": load balancer east (10.0.0.4)"
	const uploaded = "It was uploaded, so Google does not renew it."
	type want struct {
		use     string
		unused  bool
		renewal integrations.Renewal
	}
	auto := func(state integrations.RenewalState, detail string) integrations.Renewal {
		return integrations.Renewal{Automatic: true, State: state, Detail: detail}
	}
	wants := map[string]want{
		"global/uploaded": {": load balancer mail (203.0.113.8), load balancer web (203.0.113.7 and 1 more)", false, integrations.Renewal{State: "idle", Detail: uploaded}},
		"global/good":     {web, false, auto("idle", "")},
		"global/flicker":  {web, false, auto("idle", "")},
		"global/late":     {web, false, auto("failed", "The renewal is overdue.")},
		"global/shadowed": {"", true, integrations.Renewal{State: "idle", Detail: uploaded}},
		"global/spare":    {": load balancer old (no address)", true, integrations.Renewal{State: "idle", Detail: uploaded}},
		"global/broken":   {": load balancer mail (203.0.113.8)", false, integrations.Renewal{State: "idle", Detail: uploaded}},
		"us-east1/renewal": {east, false, auto("failed", "Google could not renew it, and may not try again. If it stays like this, make a new certificate to replace it. "+
			"Check that the CAA records of a.example can be read and allow the CA that Google uses. Another domain has a problem too.")},
		"us-east1/new":      {east, false, auto("needs_action", "Google cannot issue it yet. Point the DNS of new.example to a load balancer that uses this certificate, on port 443.")},
		"us-east1/fresh":    {east, false, auto("running", "")},
		"us-east1/deadused": {east, false, auto("failed", "Google could not issue it and gave up, so it has to be made again.")},
	}
	for at, want := range wants {
		where, name, _ := strings.Cut(at, "/")
		d, ok := got["//compute.googleapis.com/projects/shop-prod/"+where+"/sslCertificates/"+name]
		if !ok || d.Name != name+".example" || !reflect.DeepEqual(d.Names, []string{name + ".example"}) ||
			d.Place != "Shop (shop-prod), "+where+", "+name+want.use || d.Unused != want.unused || d.Renewal != want.renewal {
			t.Errorf("%s: got %+v, want %+v", at, d, want)
		}
	}
	if len(got) != len(wants) {
		t.Errorf("got %d, want %d", len(got), len(wants))
	}
	if d := got["//compute.googleapis.com/projects/shop-prod/global/sslCertificates/good"]; len(d.Certificates) != 1 || d.Certificates[0].DNSNames[0] != "good.example" || d.EndsAt != nil {
		t.Errorf("got %+v", d)
	}
}

func TestCertificateManager(t *testing.T) {
	f, ca := newFake(t), testcert.NewCA(t)
	f.project("shop-prod", "shop-prod", 1)
	const manager = "projects/shop-prod/locations/"
	cert := func(name, where string, ends, life time.Duration, more obj) obj {
		out := obj{"name": manager + where + "/certificates/" + name}
		if ends != 0 {
			c := ca.Issue(t, testcert.Options{Names: []string{name + ".example"}, NotBefore: time.Now().Add(ends - life), NotAfter: time.Now().Add(ends)})
			out["pemCertificate"], out["expireTime"], out["sanDnsnames"] = testcert.PEM(c), c.Leaf.NotAfter, []string{name + ".example"}
		}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	usedBy := func(names ...string) (out []obj) {
		for _, n := range names {
			out = append(out, obj{"name": n})
		}
		return out
	}
	const entry = "//certificatemanager.googleapis.com/" + manager + "global/certificateMaps/"
	served := usedBy(entry+"live/certificateMapEntries/a", entry+"live/certificateMapEntries/b")
	missing := obj{"domain": "stuck.example", "state": "FAILED", "failureReason": "CONFIG", "details": "x", "troubleshooting": obj{
		"issues": []string{"CNAME_MISMATCH"}, "cname": obj{"name": "_acme-challenge.stuck.example.", "expectedData": "1.authorize.certificatemanager.goog."}}}
	f.answers["/projects/shop-prod/locations/-/certificates"] = obj{"certificates": []obj{
		cert("mapped", "global", 40*day, 90*day, obj{"usedBy": served, "managed": obj{"state": "ACTIVE"}}),
		cert("idlemap", "global", 40*day, 90*day, obj{"usedBy": usedBy(entry + "idle/certificateMapEntries/a"), "selfManaged": obj{}}),
		cert("direct", "us-east1", 40*day, 90*day, obj{"usedBy": usedBy("//compute.googleapis.com/projects/shop-prod/locations/us-east1/targetHttpsProxies/p1"), "selfManaged": obj{}}),
		cert("gateway", "us-east1", 40*day, 90*day, obj{"usedBy": usedBy("//networkservices.googleapis.com/projects/shop-prod/locations/us-east1/gateways/swp"), "selfManaged": obj{}}),
		cert("edge", "global", 6*day, 30*day, obj{"scope": "EDGE_CACHE", "managed": obj{"state": "ACTIVE"}}),
		cert("unused", "global", 40*day, 90*day, obj{"selfManaged": obj{}}),
		cert("stuck", "global", 0, 0, obj{"usedBy": served, "sanDnsnames": []string{"stuck.example"}, "managed": obj{"state": "PROVISIONING", "domains": []string{"stuck.example"},
			"provisioningIssue": obj{"reason": "AUTHORIZATION_ISSUE", "details": "y"}, "authorizationAttemptInfo": []obj{missing, {"domain": "ok.example", "state": "AUTHORIZED"}}}}),
		cert("busy", "global", 0, 0, obj{"usedBy": served, "managed": obj{"state": "PROVISIONING", "domains": []string{"busy.example"}, "provisioningIssue": obj{"reason": "RATE_LIMITED", "details": "Too many\nrequests"}}}),
		cert("private", "global", 7*day, 60*day, obj{"usedBy": served, "managed": obj{"state": "ACTIVE", "issuanceConfig": "x"}}),
		cert("agent", "us-east1", 0, 0, obj{"usedBy": usedBy("odd"), "managedIdentity": obj{"state": "FAILED", "identity": "spiffe://pool.example/ns/a", "provisioningIssue": obj{"details": "The pool is gone."}}}),
	}}
	f.answers["/projects/shop-prod/locations/-/certificateMaps"] = obj{"certificateMaps": []obj{
		{"name": manager + "global/certificateMaps/live", "gclbTargets": []obj{{"targetHttpsProxy": "//compute.googleapis.com/projects/shop-prod/global/targetHttpsProxies/p1"}}},
		{"name": manager + "global/certificateMaps/idle"},
	}}
	f.answers["/projects/shop-prod/aggregated/targetHttpsProxies"] = obj{"items": obj{
		"global": obj{"targetHttpsProxies": []obj{{"name": "p1", "selfLink": compute + "global/targetHttpsProxies/p1", "urlMap": compute + "global/urlMaps/web"}}},
		"regions/us-east1": obj{"targetHttpsProxies": []obj{{"name": "p1", "selfLink": compute + "regions/us-east1/targetHttpsProxies/p1", "urlMap": compute + "regions/us-east1/urlMaps/east",
			"sslCertificates": []string{"//certificatemanager.googleapis.com/" + manager + "us-east1/certificates/direct"}}}},
	}}
	f.answers["/projects/shop-prod/aggregated/forwardingRules"] = obj{"items": obj{
		"global":           obj{"forwardingRules": []obj{{"target": compute + "global/targetHttpsProxies/p1", "IPAddress": "203.0.113.7"}}},
		"regions/us-east1": obj{"forwardingRules": []obj{{"target": compute + "regions/us-east1/targetHttpsProxies/p1", "IPAddress": "10.0.0.4"}}},
	}}

	got, _, err := f.read("shop-prod")
	if err != nil {
		t.Fatal(err)
	}
	const web = ": load balancer web (203.0.113.7)"
	wants := map[string]struct {
		title, use string
		unused     bool
		state      integrations.RenewalState
		detail     string
	}{
		"global/mapped":    {"mapped.example", web, false, "idle", ""},
		"global/idlemap":   {"idlemap.example", ": certificate map idle (no load balancer)", true, "idle", "It was uploaded, so Google does not renew it."},
		"us-east1/direct":  {"direct.example", ": load balancer east (10.0.0.4)", false, "idle", "It was uploaded, so Google does not renew it."},
		"us-east1/gateway": {"gateway.example", ": gateway swp", false, "idle", "It was uploaded, so Google does not renew it."},
		"global/edge":      {"edge.example", ": made for Media CDN", false, "idle", ""},
		"global/unused":    {"unused.example", "", true, "idle", "It was uploaded, so Google does not renew it."},
		"global/stuck":     {"stuck.example", web, false, "needs_action", "Google cannot issue it yet. Check that this DNS record exists: _acme-challenge.stuck.example CNAME 1.authorize.certificatemanager.goog."},
		"global/busy":      {"busy.example", web, false, "running", "Too many requests."},
		"global/private":   {"private.example", web, false, "idle", ""},
		"us-east1/agent":   {"spiffe://pool.example/ns/a", ": odd", false, "failed", "Google could not issue it and gave up, so it has to be made again. The pool is gone."},
	}
	for at, want := range wants {
		where, name, _ := strings.Cut(at, "/")
		d := got["//certificatemanager.googleapis.com/"+manager+where+"/certificates/"+name]
		if d.Name != want.title || d.Place != "shop-prod, "+where+", "+name+want.use || d.Unused != want.unused || d.Renewal.State != want.state || d.Renewal.Detail != want.detail {
			t.Errorf("%s: got %+v, want %+v", at, d, want)
		}
	}
	if len(got) != len(wants) {
		t.Errorf("got %d, want %d", len(got), len(wants))
	}
}

func TestProjects(t *testing.T) {
	f := newFake(t)
	uploaded := func(project string) obj {
		return obj{"items": obj{"global": obj{"sslCertificates": []obj{{"name": "a", "selfLink": "https://www.googleapis.com/compute/v1/projects/" + project + "/global/sslCertificates/a", "type": "SELF_MANAGED", "expireTime": time.Now().Add(day)}}}}}
	}
	f.answers["/projects:search"] = obj{"nextPageToken": "p2", "projects": []obj{f.project("team-one", "One", 1), f.project("sys-123", "Script", 9), {"projectId": "going-away", "state": "DELETE_REQUESTED"}}}
	f.answers["/projects:search?p2"] = obj{"projects": []obj{f.project("team-two", "Two", 2), f.project("team-six", "Six", 6)}}
	f.answers["/projects/team-one/aggregated/sslCertificates"] = uploaded("team-one")
	f.answers["/projects/team-two/aggregated/sslCertificates"] = uploaded("team-two")
	f.refused["/projects/team-six/aggregated/sslCertificates"] = off("Compute Engine API", "projects/106")
	got, _, err := f.read("")
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}

	// Nothing is known about how certificates are used if that cannot be read.
	f.refused["/projects/team-two/aggregated/forwardingRules"] = obj{"message": "Required 'compute.forwardingRules.list' permission."}
	f.answers["/projects/team-two/aggregated/targetHttpsProxies"] = obj{"items": obj{"global": obj{"targetHttpsProxies": []obj{{"name": "p"}}}}}
	f.answers["/projects/team-one/locations/-/certificates"] = obj{"unreachable": []string{"projects/team-one/locations/us-east1"}}
	got, _, err = f.read("")
	var gaps *integrations.Incomplete
	if !errors.As(err, &gaps) || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	const why = "2 of 3 projects could not be read completely. One (team-one): Certificate Manager could not reach us-east1. " +
		"Two (team-two): Google Cloud answered: Required 'compute.forwardingRules.list' permission."
	if gaps.Reason != why {
		t.Errorf("got %q", gaps.Reason)
	}
	for id, unread := range map[string]bool{
		"//compute.googleapis.com/projects/team-two/global/sslCertificates/a":                      true,
		"//compute.googleapis.com/projects/team-one/global/sslCertificates/a":                      false,
		"//certificatemanager.googleapis.com/projects/team-two/locations/global/certificates/a":    false,
		"//certificatemanager.googleapis.com/projects/team-one/locations/us-east1/certificates/a":  true,
		"//certificatemanager.googleapis.com/projects/team-one/locations/us-east11/certificates/a": false,
		"//certificatemanager.googleapis.com/projects/team-gone/locations/us-east1/certificates/a": false,
	} {
		if gaps.Unread(id) != unread {
			t.Errorf("unread %s: %v", id, !unread)
		}
	}

	// The API is off in the project of the service account, so this is no
	// proof that the others have nothing.
	f.refused["/projects/team-six/locations/-/certificates"] = off("Certificate Manager API", "projects/999")
	if _, _, err = f.read("team-six"); !errors.As(err, &gaps) || !strings.Contains(gaps.Reason, "has not been used in project projects/999") {
		t.Errorf("got %v", err)
	}

	f.refused["/projects/no-access"] = obj{"message": "The caller does not have permission"}
	if _, _, err = f.read("no-access"); errors.As(err, &gaps) || err == nil || err.Error() != "no-access: Google Cloud answered: The caller does not have permission." {
		t.Errorf("got %v", err)
	}

	f.answers["/projects:search"] = obj{}
	if _, _, err = f.read(""); err == nil || !strings.Contains(err.Error(), "cannot see any project") {
		t.Errorf("got %v", err)
	}
	f.refused["/token"] = true
	if _, _, err = f.read(""); err == nil || !strings.Contains(err.Error(), "rejected the credentials") {
		t.Errorf("got %v", err)
	}
}

func TestSettings(t *testing.T) {
	for name, s := range map[string]map[string]string{
		"project number": {"projects": "123456789012"},
		"project name":   {"projects": "Shop"},
		"key not JSON":   {"key": "AIza"},
		"other key":      {"key": `{"type":"external_account","token_url":"http://169.254.169.254"}`},
		"null":           {"key": "null"},
	} {
		if _, err := New(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	c, err := New(map[string]string{"projects": "shop-prod, example.com:old-one\nshop-prod"})
	if err != nil || len(c.projects) != 2 {
		t.Errorf("got %+v, %v", c, err)
	}
}
