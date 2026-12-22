package api_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scanner"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

// listen serves TLS on 127.0.0.1 until stop is called. The certificate can be swapped.
func listen(t *testing.T, c tls.Certificate) (port int, swap func(tls.Certificate), stop func()) {
	t.Helper()
	current := make(chan tls.Certificate, 1)
	current <- c
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		c := <-current
		current <- c
		return &c, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func(c tls.Certificate) { <-current; current <- c }, func() { l.Close() }
}

func scannerInput(name, ports string) obj {
	return obj{"name": name, "enabled": true, "ranges": []string{"127.0.0.1"}, "excluded": []string{}, "ports": ports, "perSecond": 1000, "scanMinutes": 1440, "adds": "issued"}
}

// scanOnce starts a scan and lets a real scanner do it.
func (c client) scanOnce(s api.Scanner, token string) api.Scanner {
	c.t.Helper()
	path := "/scanners/" + s.Id.String()
	c.want(202, "POST", path+"/scan", nil, nil)
	var before time.Time
	if s.LastScanAt != nil {
		before = *s.LastScanAt
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&scanner.Scanner{
			URL: strings.TrimSuffix(c.url, "/api/v1"), Token: token, Version: "1.2.3", HTTP: http.DefaultClient,
			Probe:   &scan.Scanner{Timeout: time.Second, AllowLocal: true},
			Connect: time.Second, Report: 2 * time.Millisecond, Poll: 10 * time.Millisecond,
		}).Run(ctx)
	}()
	for {
		c.want(200, "GET", path, nil, &s)
		if s.LastScanAt != nil && s.LastScanAt.After(before) {
			break
		}
		if ctx.Err() != nil {
			c.t.Fatalf("the scan did not finish: %+v", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	return s
}

func TestScanner(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	ca := testcert.NewCA(t)
	issued := ca.Issue(t, testcert.Options{Names: []string{"app.internal"}})
	next := ca.Issue(t, testcert.Options{Names: []string{"app.internal"}, NotAfter: time.Now().Add(95 * 24 * time.Hour)})
	known := ca.Issue(t, testcert.Options{Names: []string{"known.internal"}})
	self := tls.Certificate{Certificate: [][]byte{ca.Cert.Raw}, PrivateKey: ca.Key}
	admin.want(200, "POST", "/certificates/import", obj{"pem": testcert.PEM(known)}, nil)

	port, swap, _ := listen(t, issued)
	selfPort, _, stopSelf := listen(t, self)
	knownPort, _, _ := listen(t, known)

	var made api.NewScanner
	admin.want(201, "POST", "/scanners", scannerInput("Lab", fmt.Sprintf("%d, %d, %d", port, selfPort, knownPort)), &made)
	if made.Scanner.Connected || made.Scanner.Size != 3 || !strings.HasPrefix(made.Token, "clmscan_") {
		t.Fatalf("got %+v", made)
	}
	s := admin.scanOnce(made.Scanner, made.Token)
	if !s.Connected || s.Version != "1.2.3" || s.ServerCount != 3 || s.Scan != nil || s.NextScanAt == nil || time.Until(*s.NextScanAt) < 23*time.Hour {
		t.Fatalf("got %+v", s)
	}

	servers := func() map[int]api.ScannedServer {
		var page api.ScannedServerPage
		admin.want(200, "GET", "/scanned-servers?scannerId="+s.Id.String(), nil, &page)
		out := map[int]api.ScannedServer{}
		for _, x := range page.Items {
			out[x.Port] = x
		}
		return out
	}
	got := servers()
	if x := got[port]; len(x.Certificates) != 1 || x.Certificates[0].Name != "app.internal" || len(x.LeftOut) != 0 || !x.Current {
		t.Errorf("issued: %+v", x)
	}
	if x := got[selfPort]; len(x.Certificates) != 0 || len(x.LeftOut) != 1 || x.LeftOut[0].Name != "Test Root" {
		t.Errorf("self-signed: %+v", x)
	}
	var page api.ScannedServerPage
	for q, want := range map[string]int{"APP.int": 1, "test root": 1, "127.0.0": 3, "nothing": 0} {
		if admin.want(200, "GET", "/scanned-servers?q="+strings.ReplaceAll(q, " ", "+"), nil, &page); page.Total != want {
			t.Errorf("search %q: %d", q, page.Total)
		}
	}

	// The certificate that came from elsewhere now shows where it is used.
	detail := func(id string) (d api.CertificateDetail) {
		admin.want(200, "GET", "/certificates/"+id, nil, &d)
		return d
	}
	knownID := got[knownPort].Certificates[0].Id.String()
	d := detail(knownID)
	if d.Certificate.LocationCount != 1 || len(d.Sightings) != 2 {
		t.Fatalf("got %+v", d)
	}
	for _, x := range d.Sightings {
		if x.Source == "scan" && (x.Scanner == nil || *x.Scanner != "Lab" || *x.Location != fmt.Sprintf("127.0.0.1:%d", knownPort)) {
			t.Errorf("got %+v", x)
		}
	}
	// They are not hostnames that this server checks.
	var locations api.LocationPage
	admin.want(200, "GET", "/locations", nil, &locations)
	var sum api.CertificateSummary
	admin.want(200, "GET", "/certificates/summary", nil, &sum)
	if locations.Total != 0 || sum.Locations != 0 || sum.Total != 2 {
		t.Errorf("got %+v and %+v", locations, sum)
	}
	admin.want(404, "POST", "/locations/"+got[port].Id.String()+"/check", nil, nil)
	admin.want(404, "DELETE", "/locations/"+got[port].Id.String(), nil, nil)

	// A new certificate takes the place of the old one. A server that is off
	// is only gone after a few scans.
	oldID := got[port].Certificates[0].Id.String()
	swap(next)
	stopSelf()
	for n := 1; n <= 3; n++ {
		s = admin.scanOnce(s, made.Token)
		if x := servers()[selfPort]; x.Current != (n < 3) {
			t.Errorf("after %d scans: %+v", n, x)
		}
	}
	if s.ServerCount != 2 || len(servers()[port].Certificates) != 1 || detail(oldID).Certificate.Status != "replaced" {
		t.Errorf("after the renewal: %+v, %+v", s, servers()[port])
	}

	// What is no longer in the range is forgotten, and its certificate stays.
	admin.want(200, "PUT", "/scanners/"+s.Id.String(), scannerInput("Lab", fmt.Sprint(port)), &s)
	s = admin.scanOnce(s, made.Token)
	if len(servers()) != 1 || detail(knownID).Certificate.LocationCount != 0 {
		t.Errorf("after a smaller range: %+v", servers())
	}
	admin.want(204, "DELETE", "/scanners/"+s.Id.String(), nil, nil)
	admin.want(200, "GET", "/certificates/"+oldID, nil, nil)
	client{fixture: f, bearer: made.Token}.want(401, "POST", "/scanner/work", obj{"version": "1"}, nil)
}

// A certificate that so far was only known from the public logs is not new.
func TestScannerFindsLogged(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	ca := testcert.NewCA(t)
	logged, unknown := ca.Issue(t, testcert.Options{Names: []string{"logged.internal"}}), ca.Issue(t, testcert.Options{Names: []string{"unknown.internal"}})
	pre := certs.FromX509(logged.Leaf)
	pre.SHA256 = strings.Repeat("0", 64) // a precertificate has another one
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, f.store, func(tx pgx.Tx) error {
		_, err := store.SavePrecertificate(ctx, tx, pre)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	port, _, _ := listen(t, logged)
	otherPort, _, _ := listen(t, unknown)
	in := scannerInput("Lab", fmt.Sprintf("%d, %d", port, otherPort))
	in["adds"] = "none"
	var made api.NewScanner
	admin.want(201, "POST", "/scanners", in, &made)
	admin.scanOnce(made.Scanner, made.Token)
	var page api.CertificatePage
	admin.want(200, "GET", "/certificates", nil, &page)
	if page.Total != 1 || page.Items[0].Sha256 != certs.FromX509(logged.Leaf).SHA256 || page.Items[0].LocationCount != 1 {
		t.Errorf("got %+v", page)
	}
}

func TestScannerProtocol(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	viewer, _ := f.user(admin, "vera", "viewer")
	operator, _ := f.user(admin, "olly", "operator")
	cert := testcert.NewCA(t).Issue(t, testcert.Options{Names: []string{"app.internal"}})

	in := scannerInput("Lab", "443, 8443")
	operator.want(403, "POST", "/scanners", in, nil)
	for _, bad := range []string{"0", "nope", ""} {
		admin.want(400, "POST", "/scanners", scannerInput("Lab", bad), nil)
	}
	var a, b api.NewScanner
	admin.want(201, "POST", "/scanners", in, &a)
	admin.want(409, "POST", "/scanners", in, nil)
	admin.want(201, "POST", "/scanners", scannerInput("Other lab", "443"), &b)
	path := "/scanners/" + a.Scanner.Id.String()
	viewer.want(200, "GET", "/scanners", nil, nil)
	viewer.want(403, "POST", path+"/scan", nil, nil)

	// A scanner's token is good for its own work only, and a person's is not good for that.
	worker := client{fixture: f, bearer: a.Token}
	version := obj{"version": "1"}
	worker.want(401, "GET", "/scanners", nil, nil)
	worker.want(401, "GET", "/certificates", nil, nil)
	admin.want(401, "POST", "/scanner/work", version, nil)
	client{fixture: f}.want(401, "POST", "/scanner/results", obj{}, nil)

	type work struct {
		Scan *struct {
			ID       string
			Position int64
		}
	}
	ask := func(c client) (w work) {
		c.want(200, "POST", "/scanner/work", version, &w)
		return w
	}
	first := ask(worker).Scan
	if first == nil || first.Position != 0 {
		t.Fatalf("got %+v", first)
	}
	report := func(id string, position int, address string) obj {
		text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
		return obj{"scanId": id, "position": position, "servers": []obj{{"address": address, "port": 443, "dnsName": "app.internal", "certificates": []string{text}}}}
	}
	worker.want(400, "POST", "/scanner/results", report(first.ID, 1, "10.0.0.1"), nil)
	worker.want(400, "POST", "/scanner/results", report(first.ID, 3, "127.0.0.1"), nil)
	for range 2 { // repeating it is harmless
		worker.want(204, "POST", "/scanner/results", report(first.ID, 1, "127.0.0.1"), nil)
	}
	// After a restart, it carries on.
	if again := ask(worker).Scan; again.ID != first.ID || again.Position != 1 {
		t.Errorf("got %+v", again)
	}
	// Another speed keeps the position, and other ports start over.
	in["perSecond"] = 5
	admin.want(200, "PUT", path, in, nil)
	worker.want(409, "POST", "/scanner/results", report(first.ID, 2, "127.0.0.1"), nil)
	if again := ask(worker).Scan; again.ID == first.ID || again.Position != 1 {
		t.Errorf("got %+v", again)
	}
	in["ports"] = "443"
	admin.want(200, "PUT", path, in, nil)
	last := ask(worker).Scan
	if last.Position != 0 {
		t.Errorf("got %+v", last)
	}
	worker.want(204, "POST", "/scanner/results", report(last.ID, 1, "127.0.0.1"), nil)
	if w := ask(worker); w.Scan != nil {
		t.Errorf("work right after a scan: %+v", w.Scan)
	}

	// The same address in another network is another server.
	other := client{fixture: f, bearer: b.Token}
	other.want(409, "POST", "/scanner/results", report(last.ID, 1, "127.0.0.1"), nil)
	other.want(204, "POST", "/scanner/results", report(ask(other).Scan.ID, 1, "127.0.0.1"), nil)
	var page api.ScannedServerPage
	viewer.want(200, "GET", "/scanned-servers?q=app.internal", nil, &page)
	if page.Total != 2 || page.Items[0].DnsName != "app.internal" || page.Items[0].Certificates[0].Id != page.Items[1].Certificates[0].Id {
		t.Errorf("got %+v", page)
	}

	var renewed api.NewScanner
	admin.want(200, "POST", path+"/token", nil, &renewed)
	worker.want(401, "POST", "/scanner/work", version, nil)
	worker.bearer = renewed.Token
	in["enabled"] = false
	admin.want(200, "PUT", path, in, nil)
	if w := ask(worker); w.Scan != nil {
		t.Error("a scanner that is off got work")
	}
	operator.want(409, "POST", path+"/scan", nil, nil)

	var alerts int
	in["enabled"] = true
	admin.want(200, "PUT", path, in, nil)
	if _, err := f.store.Exec(context.Background(), `UPDATE scanners SET last_seen_at = now() - interval '7 hours' WHERE id = $1`, a.Scanner.Id); err != nil {
		t.Fatal(err)
	}
	if err := f.store.QueryRow(context.Background(), `SELECT count(*) FROM (SELECT * FROM alerts UNION ALL SELECT * FROM scanner_alerts) a WHERE kind = 'scanner'`).Scan(&alerts); err != nil || alerts != 1 {
		t.Errorf("%d alerts, %v", alerts, err)
	}
}
