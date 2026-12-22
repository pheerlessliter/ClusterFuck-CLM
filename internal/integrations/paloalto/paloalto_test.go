package paloalto

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testpan"
)

const gateway = `<vsys><entry name="vsys1"><global-protect><global-protect-gateway><entry name="gw"><ssl-tls-service-profile>vpn</ssl-tls-service-profile></entry></global-protect-gateway></global-protect>
	<rulebase><decryption><rules><entry name="inbound web"><type><ssl-inbound-inspection>web</ssl-inbound-inspection></type></entry></rules></decryption></rulebase></entry></vsys>`

func setup(t *testing.T) (*testpan.Firewall, *testcert.CA, installer) {
	ca := testcert.NewCA(t)
	f := testpan.New("key", "clm")
	soon := time.Now().Add(10 * 24 * time.Hour)
	f.Add(
		testpan.Certificate{Name: "vpn-2025", PEM: testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"vpn.example.com", "gw.example.com"}, NotAfter: soon}))},
		testpan.Certificate{Name: "web", PEM: testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"web.example.com"}}))},
		testpan.Certificate{Name: "old", PEM: testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"old.example.com"}}))},
		testpan.Certificate{Name: "root", PEM: ca.PEM(), CA: true, NoKey: true},
		testpan.Certificate{Name: "asked", CSR: "a request"},
	)
	f.Profile("vpn", "vpn-2025")
	f.Rest = gateway
	server := httptest.NewTLSServer(f)
	t.Cleanup(server.Close)
	c, err := New(server.Listener.Addr().String(), "key", fingerprint(server.Certificate()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f, ca, installer{Client: c, admin: "clm", every: time.Millisecond}
}

func list(t *testing.T, c integrations.DeploymentLister) (out map[string]integrations.Deployment, skipped int, err error) {
	out = map[string]integrations.Deployment{}
	skipped, err = c.Deployments(t.Context(), nil, func(d integrations.Deployment) error { out[d.ExternalID] = d; return nil })
	return out, skipped, err
}

func TestDeployments(t *testing.T) {
	_, _, c := setup(t)
	all, skipped, err := list(t, c)
	if err != nil || skipped != 0 || len(all) != 3 {
		t.Fatalf("got %d, skipped %d: %v", len(all), skipped, err)
	}
	vpn := all["shared/profile/vpn"]
	if vpn.Place != "fw1: GlobalProtect gateway gw, profile vpn" || vpn.Unused || !vpn.Installable || vpn.Name != "vpn.example.com" || len(vpn.Certificates) != 1 {
		t.Errorf("vpn: %+v", vpn)
	}
	if web := all["shared/certificate/web"]; web.Place != "fw1: decryption rule inbound web, certificate web" || web.Unused || web.Installable {
		t.Errorf("web: %+v", web)
	}
	if old := all["shared/certificate/old"]; !old.Unused {
		t.Errorf("old: %+v", old)
	}
}

func TestTrust(t *testing.T) {
	ca := testcert.NewCA(t)
	server := httptest.NewTLSServer(testpan.New("key", "clm"))
	defer server.Close()
	host := server.Listener.Addr().String()
	for _, tc := range []struct {
		name, key, pin, want string
		roots                *x509.CertPool
	}{
		{"unknown CA", "key", "", "is not trusted", ca.Pool()},
		{"other fingerprint", "key", strings.Repeat("ab", 32), "is not trusted", ca.Pool()},
		{"wrong key", "nope", fingerprint(server.Certificate()), "Invalid Credential", nil},
		{"known CA", "key", "", "", pool(server.Certificate())},
	} {
		c, err := New(host, tc.key, tc.pin, nil, tc.roots)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = list(t, c)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	for _, host := range []string{"", "fw1/api", "user@fw1", "http://fw1"} {
		if _, err := New(host, "key", "", nil, nil); err == nil {
			t.Errorf("%q was accepted", host)
		}
	}
}

func pool(c *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

func TestPanorama(t *testing.T) {
	ca := testcert.NewCA(t)
	text := func(name string) string {
		return testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{name}}))
	}
	c, err := read(strings.NewReader(`<response status="success"><result><config><readonly><shared><certificate><entry name="no"><public-key>x</public-key></entry></certificate></shared></readonly>
		<devices><entry name="localhost.localdomain"><template>
		<entry name="edge"><config><shared><certificate><entry name="web"><public-key>` + text("edge.example.com") + `</public-key><private-key>x</private-key></entry></certificate></shared>
			<devices><entry name="localhost.localdomain"><vsys><entry name="vsys2"><ssl-tls-service-profile><entry name="p"><certificate>web</certificate></entry></ssl-tls-service-profile></entry></vsys></entry></devices></config></entry>
		<entry name="lab"><config><shared><certificate><entry name="web"><public-key>` + text("lab.example.com") + `</public-key></entry></certificate></shared></config></entry>
		</template><device-group><entry name="web"><certificate>web</certificate></entry></device-group></entry></devices></config></result></response>`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.certificates) != 2 || len(c.profiles) != 1 || len(c.uses) != 0 {
		t.Fatalf("got %+v", c)
	}
	o, ok := find(c.certificates, scope{"edge", "vsys2"}, "web")
	if !ok || o.String() != "template edge/shared" {
		t.Errorf("found %v, %v", o, ok)
	}
	for name, text := range map[string]string{
		"cut off": `<response status="success"><result><config><shared>`,
		"refused": `<response status="error"><msg><line>Not allowed</line></msg></response>`,
		"empty":   ``,
	} {
		if _, err := read(strings.NewReader(text)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// renew goes on until there is a certificate waiting to go live.
func renew(t *testing.T, f *testpan.Firewall, ca *testcert.CA, c installer) integrations.Installation {
	t.Helper()
	const at = "shared/profile/vpn"
	look := func(want integrations.InstallState) integrations.Installation {
		t.Helper()
		i, err := c.Installation(t.Context(), at)
		if err != nil || i.State != want {
			t.Fatalf("got %+v, %v, want %s", i, err, want)
		}
		return i
	}
	look(integrations.InstallIdle)
	if err := c.Start(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	i := look(integrations.InstallWants)
	if len(i.ID) > 31 || len(i.Requests) != 1 {
		t.Fatalf("got %+v", i)
	}
	// CAs shorten what they issue, so it can end before the one it replaces.
	cert, err := ca.Answer(i.Requests[0], time.Now(), time.Now().Add(5*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Upload(t.Context(), at, i.ID, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), ca.PEM()); err != nil {
		t.Fatal(err)
	}
	if text := f.Certificate(i.ID).PEM; strings.Count(text, "BEGIN") != 1 {
		t.Errorf("the root was sent along: %s", text)
	}
	if now, next := f.Profiles("vpn"); now != "vpn-2025" || next != "vpn-2025" {
		t.Errorf("the profile changed too early: %s, %s", now, next)
	}
	i = look(integrations.InstallAsks)
	if i.Question != integrations.AskLive {
		t.Errorf("got %+v", i)
	}
	return i
}

func TestRenewal(t *testing.T) {
	f, ca, c := setup(t)
	f.Polls = 3
	i := renew(t, f, ca, c)
	if err := c.Accept(t.Context(), "shared/profile/vpn", i); err != nil {
		t.Fatal(err)
	}
	if now, _ := f.Profiles("vpn"); now != i.ID {
		t.Errorf("live is %s", now)
	}
	cert, _ := first(f.Certificate(i.ID).PEM)
	served, err := c.Serving(t.Context(), "shared/profile/vpn")
	if err != nil || !slices.Equal(served, []string{fingerprint(cert)}) {
		t.Errorf("serves %v, %v", served, err)
	}
	if !same(names(cert), []string{"vpn.example.com", "gw.example.com"}) {
		t.Errorf("names %v", names(cert))
	}
	if after, err := c.Installation(t.Context(), "shared/profile/vpn"); err != nil || after.State != integrations.InstallIdle {
		t.Errorf("afterwards %+v, %v", after, err)
	}
}

func TestFailedCommit(t *testing.T) {
	f, ca, c := setup(t)
	i := renew(t, f, ca, c)
	f.FailCommit = "vsys1 is broken"
	err := c.Accept(t.Context(), "shared/profile/vpn", i)
	var unsure *integrations.Unsure
	if err == nil || errors.As(err, &unsure) || !strings.Contains(err.Error(), "vsys1 is broken") {
		t.Errorf("got %v", err)
	}
	if now, next := f.Profiles("vpn"); now != "vpn-2025" || next != "vpn-2025" {
		t.Errorf("the profile was not set back: %s, %s", now, next)
	}
}

func TestSlowCommit(t *testing.T) {
	f, ca, c := setup(t)
	i := renew(t, f, ca, c)
	f.Polls = 1 << 30
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var unsure *integrations.Unsure
	if err := c.Accept(ctx, "shared/profile/vpn", i); !errors.As(err, &unsure) {
		t.Fatalf("got %v", err)
	}
	if now, err := c.Installation(t.Context(), "shared/profile/vpn"); err != nil || now.State != integrations.InstallWorking || now.ID != i.ID {
		t.Errorf("got %+v, %v", now, err)
	}
}

func TestOthersChanges(t *testing.T) {
	f, ca, c := setup(t)
	i := renew(t, f, ca, c)
	if err := c.assign(t.Context(), place{shared, "vpn"}, "web"); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(t.Context(), "shared/profile/vpn", i); err == nil || !strings.Contains(err.Error(), "someone else") {
		t.Errorf("got %v", err)
	}
	if _, next := f.Profiles("vpn"); next != "web" {
		t.Errorf("someone else's change is gone: %s", next)
	}
}

func TestRenewable(t *testing.T) {
	ca := testcert.NewCA(t)
	five := ca.Issue(t, testcert.Options{Names: []string{"a.example", "b.example", "c.example", "d.example", "e.example"}})
	if err := renewable(five.Leaf); err == nil {
		t.Error("five names were accepted")
	}
	g, err := like(ca.Issue(t, testcert.Options{Names: []string{"a.example"}, RSA: true}).Leaf)
	if err != nil || g.RSA != 2048 || g.ECDSA != 0 {
		t.Errorf("got %+v, %v", g, err)
	}
	for _, id := range []string{"template edge/shared/profile/p", "shared/certificate/web", "shared/profile/a']", ""} {
		if _, err := parsePlace(id); err == nil {
			t.Errorf("%q was accepted", id)
		}
	}
}
