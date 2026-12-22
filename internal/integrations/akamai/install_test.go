package akamai

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

func TestInstallation(t *testing.T) {
	enrollment := func(pending string) string {
		return `{"id":7,"ra":"third-party","changeManagement":true,"csr":{"cn":"a.example"},"extra":{"n":12345678901234567890},
			"maxAllowedSanNames":100,"pendingChanges":[` + pending + `]}`
	}
	const pending = `{"changeType":"renewal","location":"/cps/v2/enrollments/7/changes/9"}`
	var status, state, info string
	var pend string
	type sent struct{ method, uri, content, body string }
	var got []sent
	code := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			body, _ := io.ReadAll(r.Body)
			got = append(got, sent{r.Method, r.URL.RequestURI(), r.Header.Get("Content-Type"), string(body)})
			w.WriteHeader(code)
			io.WriteString(w, `{"title":"Bad","detail":"The certificate does not match."}`)
			return
		}
		switch p := strings.TrimPrefix(r.URL.Path, "/cps/v2/enrollments/7"); p {
		case "":
			io.WriteString(w, enrollment(pend))
		case "/changes/9":
			io.WriteString(w, `{"allowedInput":[`+status+`],"statusInfo":{"state":"`+state+`","description":"Something."}}`)
		default:
			if !strings.HasPrefix(p, "/changes/9/input/info/") {
				w.WriteHeader(404)
			}
			io.WriteString(w, info)
		}
	}))
	defer srv.Close()
	client, err := New(srv.URL, []string{"1"}, "a", "b", "c")
	if err != nil {
		t.Fatal(err)
	}
	client.rest.Every = 0
	c, ctx := installer{client}, t.Context()

	input := func(name string) string {
		return `{"type":"x","requiredToProceed":true,"info":"/i","update":"/cps/v2/enrollments/7/changes/9/input/update/` + name + `"}`
	}
	upload := input(uploadInput)
	for _, x := range []struct {
		name, pend, status, state, info string
		want                            integrations.InstallState
		question                        integrations.Question
		detail                          string
	}{
		{"nothing", "", "", "", "", integrations.InstallIdle, "", ""},
		{"finished", pending, "", "completed", "", integrations.InstallIdle, "", ""},
		{"busy", pending, "", "running", "", integrations.InstallWorking, "", ""},
		{"wants", pending, upload, "awaiting-input", `{"csrs":[{"csr":"A","keyAlgorithm":"RSA"},{"csr":"B","keyAlgorithm":"ECDSA"}]}`, integrations.InstallWants, "", ""},
		{"early warning", pending, input(beforeInput), "awaiting-input", `{"warnings":"CAA\n is odd."}`, integrations.InstallAsks, integrations.AskBefore, "Akamai warns: CAA is odd."},
		{"late warning", pending, upload + "," + input(afterInput), "awaiting-input", `{"warnings":"No chain."}`, integrations.InstallAsks, integrations.AskAfter, "Akamai warns: No chain."},
		{"staging", pending, input(managementInput), "awaiting-input", `{"validationResult":null}`, integrations.InstallAsks, integrations.AskLive, "It is on Akamai's staging network, where you can test it. The production network is next."},
		{"staging warning", pending, input(managementInput), "awaiting-input", `{"validationResult":{"errors":null,"warnings":[{"message":"b.example is still live."}]}}`,
			integrations.InstallAsks, integrations.AskLiveWarning, "It is on Akamai's staging network, where you can test it. The production network is next. Akamai warns: b.example is still live."},
		{"unknown", pending, input("something-new"), "awaiting-input", "", integrations.InstallFailed, "", "It waits for something that can only be answered there: Something."},
		{"stopped", pending, "", "error", "", integrations.InstallFailed, "", "Something."},
	} {
		pend, status, state, info = x.pend, x.status, x.state, x.info
		i, err := c.Installation(ctx, "7")
		if err != nil || i.State != x.want || i.Question != x.question || i.Detail != x.detail || i.Unguarded || (i.ID == "9") != (x.want != integrations.InstallIdle) {
			t.Errorf("%s: %+v, %v", x.name, i, err)
		}
		if x.name == "wants" && !slices.Equal(i.Requests, []string{"A", "B"}) {
			t.Errorf("got %v", i.Requests)
		}
	}

	if err := c.Start(ctx, "7"); err != nil {
		t.Fatal(err)
	}
	if g := got[0]; g.method != "PUT" || g.uri != "/cps/v2/enrollments/7?allow-cancel-pending-changes=false&force-renewal=true" ||
		g.content != "application/vnd.akamai.cps.enrollment.v11+json" || !strings.Contains(g.body, `"n":12345678901234567890`) ||
		strings.Contains(g.body, "pendingChanges") || strings.Contains(g.body, `"id"`) || strings.Contains(g.body, "maxAllowed") {
		t.Errorf("got %+v", g)
	}
	ca := testcert.NewCA(t)
	cert := testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"a.example"}}))
	middle := testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"middle"}}))
	root := testcert.PEM(tls.Certificate{Certificate: [][]byte{ca.Cert.Raw}})
	if err := c.Upload(ctx, "7", "9", cert, middle+root); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Items []map[string]string `json:"certificatesAndTrustChains"`
	}
	json.Unmarshal([]byte(got[1].body), &body)
	if g := got[1]; g.uri != "/cps/v2/enrollments/7/changes/9/input/update/third-party-cert-and-trust-chain" || len(body.Items) != 1 ||
		body.Items[0]["certificate"] != cert || body.Items[0]["trustChain"] != middle || body.Items[0]["keyAlgorithm"] != "ECDSA" {
		t.Errorf("got %+v", g)
	}
	if err := c.Accept(ctx, "7", integrations.Installation{ID: "9", Question: integrations.AskLive}); err != nil {
		t.Fatal(err)
	}
	if g := got[2]; !strings.HasSuffix(g.uri, "/change-management-ack") || g.body != `{"acknowledgement":"acknowledge"}` {
		t.Errorf("got %+v", g)
	}

	// Akamai's reason reaches the person, and nothing is sent twice.
	code = 400
	var unsure *integrations.Unsure
	if err := c.Upload(ctx, "7", "9", cert, ""); err == nil || errors.As(err, &unsure) || !strings.Contains(err.Error(), "does not match") || len(got) != 4 {
		t.Errorf("got %v after %d", err, len(got))
	}
	code = 502
	if err := c.Upload(ctx, "7", "9", cert, ""); !errors.As(err, &unsure) || len(got) != 5 {
		t.Errorf("got %v after %d", err, len(got))
	}
	if _, err := c.Installation(ctx, "7/../8"); err == nil {
		t.Error("accepted a bad enrollment")
	}
}
