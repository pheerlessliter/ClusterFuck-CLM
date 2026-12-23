package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

type obj = map[string]any

const day = 24 * time.Hour

// fakeCert is a certificate as ACM describes it. A certificate without a PEM
// is a request that was never issued.
type fakeCert struct {
	detail obj
	pem    string
	n2     bool // listed only when asked for by its root
}

// fakeAWS answers for STS, Organizations and ACM on one address. It works out
// the account from the access key, which AssumeRole makes for each account.
type fakeAWS struct {
	mu       sync.Mutex
	certs    map[string]*fakeCert // by ARN
	accounts []obj
	denied   map[string]bool // account, or "account region"
	calls    map[string]int
	answers  map[string]any // other operations

	// The one TXT record of the zone in account 222222222222: its values, and
	// what a listing shows after it.
	txt     []string
	routing string // XML for a routing policy
	changes []string
}

type rrset struct {
	Name, Type string
	TTL        int
	Values     []string `xml:"ResourceRecords>ResourceRecord>Value"`
}

// records is all or nothing, as in Route 53.
func (f *fakeAWS) records(w http.ResponseWriter, r *http.Request) {
	const name = "_acme-challenge.shop.example."
	if r.Method == "GET" {
		if q := r.URL.Query(); q.Get("name")+"." != name || q.Get("type") != "TXT" {
			http.Error(w, "a listing of everything", 400)
			return
		}
		set := "<ResourceRecordSet><Name>www.shop.example.</Name><Type>A</Type><TTL>5</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>"
		if len(f.txt) > 0 {
			set = "<ResourceRecordSet><Name>" + name + "</Name><Type>TXT</Type>" + f.routing + "<TTL>300</TTL><ResourceRecords>"
			for _, v := range f.txt {
				set += "<ResourceRecord><Value>" + v + "</Value></ResourceRecord>"
			}
			set += "</ResourceRecords></ResourceRecordSet>"
		}
		fmt.Fprint(w, "<ListResourceRecordSetsResponse><ResourceRecordSets>"+set+"</ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>")
		return
	}
	var in struct {
		Changes []struct {
			Action string
			Set    rrset `xml:"ResourceRecordSet"`
		} `xml:"ChangeBatch>Changes>Change"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	now := f.txt
	for _, c := range in.Changes {
		f.changes = append(f.changes, fmt.Sprint(c.Action, " ", c.Set.TTL, " ", strings.Join(c.Set.Values, " ")))
		switch {
		case c.Action == "DELETE" && slices.Equal(c.Set.Values, now):
			now = nil
		case c.Action == "CREATE" && now == nil:
			now = c.Set.Values
		default:
			w.WriteHeader(400)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>It has changed.</Message></Error></ErrorResponse>`)
			return
		}
	}
	f.txt = now
	fmt.Fprint(w, "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status><SubmittedAt>2026-01-01T00:00:00Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>")
}

func newFake(t *testing.T) *fakeAWS {
	f := &fakeAWS{certs: map[string]*fakeCert{}, denied: map[string]bool{}, calls: map[string]int{}, answers: map[string]any{}}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	return f
}

var credential = regexp.MustCompile(`Credential=\w*?(\d{12})/\d+/([\w-]+)/`)

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	who := credential.FindStringSubmatch(r.Header.Get("Authorization"))
	if who == nil {
		http.Error(w, "unsigned", 400)
		return
	}
	account, region := who[1], who[2]
	fail := func(code, message string) {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(obj{"__type": code, "message": message})
	}
	if path, ok := strings.CutPrefix(r.URL.Path, "/2013-04-01/hostedzone"); ok {
		w.Header().Set("Content-Type", "text/xml")
		zone := func(id, private string) string {
			return "<HostedZone><Id>/hostedzone/" + id + "</Id><Name>Shop.example.</Name><CallerReference>x</CallerReference><Config><PrivateZone>" + private + "</PrivateZone></Config></HostedZone>"
		}
		switch {
		case strings.HasPrefix(path, "/Z222222222222/rrset"):
			f.records(w, r)
		case f.denied[account+" dns"]:
			w.WriteHeader(403)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>No.</Message></Error></ErrorResponse>`)
		case path == "/Z"+account:
			fmt.Fprint(w, "<GetHostedZoneResponse>"+zone("Z"+account, "false")+"<DelegationSet><NameServers><NameServer>ns-1.awsdns-01.org</NameServer></NameServers></DelegationSet></GetHostedZoneResponse>")
		default:
			fmt.Fprint(w, "<ListHostedZonesResponse><HostedZones>"+zone("Z"+account, "false")+zone("private", "true")+"</HostedZones><IsTruncated>false</IsTruncated><MaxItems>100</MaxItems></ListHostedZonesResponse>")
		}
		return
	}
	target := r.Header.Get("X-Amz-Target")
	if target == "" {
		r.ParseForm()
		f.calls[r.Form.Get("Action")]++
		w.Header().Set("Content-Type", "text/xml")
		if r.Form.Get("Action") == "GetCallerIdentity" {
			fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::%[1]s:user/clm</Arn><Account>%[1]s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, account)
			return
		}
		to := strings.Split(r.Form.Get("RoleArn"), ":")[4]
		if f.denied[to] || r.Form.Get("RoleArn") != "arn:aws:iam::"+to+":role/clm-read" || r.Form.Get("ExternalId") != "shared" {
			w.WriteHeader(403)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized to perform: sts:AssumeRole</Message></Error></ErrorResponse>`)
			return
		}
		fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA%s</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
			to, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_, op, _ := strings.Cut(target, ".")
	f.calls[op]++
	var in struct {
		CertificateArn, CertificateIdentifier, NextToken string
		RootHierarchyTypes, CertificateKeyPairOrigins    []string
		Includes                                         struct{ KeyTypes []string }
	}
	json.NewDecoder(r.Body).Decode(&in)
	answer := func(v any) { json.NewEncoder(w).Encode(v) }
	switch op {
	case "ListAccounts":
		answer(obj{"Accounts": f.accounts})
	case "ListCertificates":
		if f.denied[account+" "+region] {
			fail("AccessDeniedException", "Not authorized to perform: acm:ListCertificates")
			return
		}
		if !slices.Contains(in.Includes.KeyTypes, "EC_prime256v1") || !slices.Contains(in.CertificateKeyPairOrigins, "ACME") {
			fail("ValidationException", "some certificates would be left out")
			return
		}
		// One per page, to see that every page is read.
		var arns []string
		for _, id := range slices.Sorted(maps.Keys(f.certs)) {
			if strings.HasPrefix(id, "arn:aws:acm:"+region+":"+account+":") && f.certs[id].n2 == (len(in.RootHierarchyTypes) > 0) && id > in.NextToken {
				arns = append(arns, id)
			}
		}
		out := obj{"CertificateSummaryList": []obj{}}
		if len(arns) > 0 {
			d := f.certs[arns[0]].detail
			users, _ := d["InUseBy"].([]string)
			out["CertificateSummaryList"] = []obj{{"CertificateArn": arns[0], "InUse": len(users) > 0, "Status": d["Status"], "NotAfter": d["NotAfter"], "Exported": d["Exported"]}}
			if len(arns) > 1 {
				out["NextToken"] = arns[0]
			}
		}
		answer(out)
	case "DescribeCertificate":
		answer(obj{"Certificate": f.certs[in.CertificateArn].detail})
	case "GetCertificate":
		answer(obj{"Certificate": f.certs[in.CertificateArn].pem})
	default:
		if v, ok := f.answers[op+" "+in.CertificateIdentifier]; ok {
			answer(v)
		} else if v, ok := f.answers[op]; ok {
			answer(v)
		} else {
			fail("ResourceNotFoundException", "No such thing")
		}
	}
}

// add stores a certificate that ends in the given time and returns its ARN.
func (f *fakeAWS) add(t *testing.T, ca *testcert.CA, account, region, name string, ends time.Duration, more obj) string {
	id := fmt.Sprintf("arn:aws:acm:%s:%s:certificate/%s", region, account, name)
	end := time.Now().Add(ends)
	d := obj{"CertificateArn": id, "DomainName": name, "SubjectAlternativeNames": []string{name}, "Status": "ISSUED", "Type": "AMAZON_ISSUED",
		"RenewalEligibility": "ELIGIBLE", "NotAfter": end.Unix(), "IssuedAt": time.Now().Unix(), "InUseBy": []string{"arn:aws:cloudfront::" + account + ":distribution/E1"}}
	maps.Copy(d, more)
	cert := &fakeCert{detail: d}
	if d["Status"] == "PENDING_VALIDATION" {
		delete(d, "NotAfter")
		delete(d, "IssuedAt")
	} else {
		cert.pem = testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{name}, NotAfter: end}))
	}
	f.certs[id] = cert
	return id
}

func settings(more map[string]string) map[string]string {
	s := map[string]string{"scope": listed, "regions": "us-east-1, eu-west-1", "access_key_id": "AKIA111111111111", "secret_access_key": "s"}
	maps.Copy(s, more)
	return s
}

func read(t *testing.T, s map[string]string) (map[string]integrations.Deployment, int, error) {
	t.Helper()
	c, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]integrations.Deployment{}
	skipped, err := c.Deployments(t.Context(), nil, func(d integrations.Deployment) error {
		if _, twice := found[d.ExternalID]; twice {
			t.Errorf("%s was saved twice", d.ExternalID)
		}
		found[d.ExternalID] = d
		return nil
	})
	return found, skipped, err
}

func TestOneAccount(t *testing.T) {
	f := newFake(t)
	ca := testcert.NewCA(t)
	const me = "111111111111"
	add := func(name string, ends time.Duration, more obj) string {
		return f.add(t, ca, me, "us-east-1", name, ends, more)
	}
	unused := []string{}
	pending := []obj{
		{"DomainName": "ok.example", "ValidationStatus": "SUCCESS", "ValidationMethod": "DNS"},
		{"DomainName": "stuck.example", "ValidationStatus": "PENDING_VALIDATION", "ValidationMethod": "DNS",
			"ResourceRecord": obj{"Name": "_a.stuck.example.", "Type": "CNAME", "Value": "_b.acm-validations.aws."}},
	}
	const fix = "AWS cannot validate stuck.example. Check that this DNS record exists: _a.stuck.example CNAME _b.acm-validations.aws."

	add("gone.example", -day, obj{"InUseBy": unused})
	add("never.example", day, obj{"InUseBy": unused, "Status": "VALIDATION_TIMED_OUT"})
	n2 := add("n2.example", 90*day, nil)
	f.certs[n2].n2 = true
	broken := add("broken.example", 90*day, nil)
	f.certs[broken].pem = "nonsense"
	users := []string{"arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/shop/1a", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/old",
		"arn:aws:cloudfront::1:distribution/E1", "arn:aws:apigateway:us-east-1::/domainnames/api.example", "odd"}

	tests := map[string]struct {
		place  string
		unused bool
		want   integrations.Renewal
	}{
		n2:     {": CloudFront E1", false, integrations.Renewal{Automatic: true, State: "idle"}},
		broken: {": CloudFront E1", false, integrations.Renewal{Automatic: true, State: "idle"}},
		add("ok.example", 90*day, obj{"InUseBy": users}):                                                                                                      {": API Gateway api.example, CloudFront E1, load balancer old, 2 more", false, integrations.Renewal{Automatic: true, State: "idle"}},
		add("late.example", 13*day, nil):                                                                                                                      {": CloudFront E1", false, integrations.Renewal{Automatic: true, State: "failed", Detail: "The renewal is overdue."}},
		add("imported.example", 5*day, obj{"Type": "IMPORTED", "RenewalEligibility": "INELIGIBLE"}):                                                           {": CloudFront E1", false, integrations.Renewal{State: "idle", Detail: "It was imported, so AWS does not renew it."}},
		add("unused.example", 5*day, obj{"InUseBy": unused, "RenewalEligibility": "INELIGIBLE"}):                                                              {"", true, integrations.Renewal{State: "idle", Detail: "AWS only renews certificates that are in use."}},
		add("exported.example", 90*day, obj{"InUseBy": unused, "Exported": true}):                                                                             {": exported for use outside ACM", false, integrations.Renewal{Automatic: true, State: "idle"}},
		add("running.example", 40*day, obj{"RenewalSummary": obj{"RenewalStatus": "PENDING_AUTO_RENEWAL", "UpdatedAt": 1}}):                                   {": CloudFront E1", false, integrations.Renewal{Automatic: true, State: "running"}},
		add("stuck.example", 40*day, obj{"RenewalSummary": obj{"RenewalStatus": "PENDING_VALIDATION", "UpdatedAt": 1, "DomainValidationOptions": pending}}):   {": CloudFront E1", false, integrations.Renewal{Automatic: true, State: "needs_action", Detail: fix}},
		add("caa.example", 40*day, obj{"RenewalSummary": obj{"RenewalStatus": "FAILED", "UpdatedAt": 1, "RenewalStatusReason": "CAA_ERROR"}}):                 {": CloudFront E1", false, integrations.Renewal{Automatic: true, State: "failed", Detail: "AWS could not renew it: caa error."}},
		add("new.example", 0, obj{"InUseBy": unused, "Status": "PENDING_VALIDATION", "RenewalEligibility": "INELIGIBLE", "DomainValidationOptions": pending}): {"", true, integrations.Renewal{State: "needs_action", Detail: "The certificate is not issued yet. " + fix}},
	}
	found, skipped, err := read(t, settings(nil))
	if err != nil || skipped != 1 || len(found) != len(tests) {
		t.Fatalf("got %d, skipped %d: %v", len(found), skipped, err)
	}
	for id, want := range tests {
		d := found[id]
		if d.Renewal != want.want || d.Place != me+", us-east-1"+want.place || d.Unused != want.unused {
			t.Errorf("%s: got %+v", id, d)
		}
		issued := f.certs[id].pem != "" && id != broken
		if len(d.Certificates) == 1 != issued || issued && d.EndsAt != nil || id == broken && d.EndsAt == nil {
			t.Errorf("%s: got %d certificates, ending %v", id, len(d.Certificates), d.EndsAt)
		}
	}
	if f.calls["AssumeRole"]+f.calls["ListAccounts"] != 0 {
		t.Errorf("one account needs neither a role nor the organization: %v", f.calls)
	}
}

func TestOrganization(t *testing.T) {
	f := newFake(t)
	ca := testcert.NewCA(t)
	for i := 1; i <= 20; i++ {
		id := strings.Repeat(fmt.Sprintf("%02d", i+10), 6)
		if i == 1 {
			id = "111111111111"
		}
		f.accounts = append(f.accounts, obj{"Id": id, "Name": fmt.Sprintf("team-%d", i), "State": "ACTIVE"})
		f.add(t, ca, id, "us-east-1", "a.example", 90*day, nil)
		f.add(t, ca, id, "eu-west-1", "b.example", 90*day, nil)
	}
	f.accounts = append(f.accounts, obj{"Id": "999999999999", "Name": "closed", "State": "SUSPENDED"})
	org := settings(map[string]string{"scope": organization, "role": "clm-read", "external_id": "shared"})

	found, _, err := read(t, org)
	if err != nil || len(found) != 40 || f.calls["AssumeRole"] != 19 {
		t.Fatalf("got %d with %v: %v", len(found), f.calls, err)
	}
	if d := found["arn:aws:acm:eu-west-1:121212121212:certificate/b.example"]; d.Place != "team-2 (121212121212), eu-west-1: CloudFront E1" {
		t.Errorf("got %+v", d)
	}

	// One account refuses the role and another blocks a Region.
	f.denied["121212121212"], f.denied["131313131313 eu-west-1"] = true, true
	found, _, err = read(t, org)
	var gaps *integrations.Incomplete
	if !errors.As(err, &gaps) || len(found) != 37 {
		t.Fatalf("got %d: %v", len(found), err)
	}
	const want = "2 of 20 accounts could not be read. team-2 (121212121212): AWS answered AccessDenied: Not authorized to perform: sts:AssumeRole. " +
		"team-3 (131313131313) in eu-west-1: AWS answered AccessDeniedException: Not authorized to perform: acm:ListCertificates."
	if gaps.Reason != want {
		t.Errorf("got %s", gaps.Reason)
	}
	for id, unread := range map[string]bool{
		"arn:aws:acm:us-east-1:121212121212:certificate/a": true, "arn:aws:acm:eu-west-1:131313131313:certificate/a": true,
		"arn:aws:acm:us-east-1:131313131313:certificate/a": false, "arn:aws:acm:eu-west-1:999999999999:certificate/a": false,
	} {
		if gaps.Unread(id) != unread {
			t.Errorf("%s: want unread %t", id, unread)
		}
	}

	// Nothing could be read, so nothing is known to be gone either.
	_, _, err = read(t, settings(map[string]string{"accounts": "121212121212", "role": "clm-read", "external_id": "shared"}))
	if err == nil || errors.As(err, &gaps) || err.Error() != "121212121212: AWS answered AccessDenied: Not authorized to perform: sts:AssumeRole" {
		t.Errorf("got %v", err)
	}
}

func TestZones(t *testing.T) {
	f := newFake(t)
	f.accounts = []obj{{"Id": "111111111111", "Name": "main", "State": "ACTIVE"}, {"Id": "222222222222", "Name": "web", "State": "ACTIVE"}, {"Id": "333333333333", "Name": "locked", "State": "ACTIVE"}}
	f.denied["333333333333 dns"] = true
	zones := func(more map[string]string) ([]integrations.Zone, error) {
		s := settings(map[string]string{"scope": organization, "role": "clm-read", "external_id": "shared", "dns": readZones})
		maps.Copy(s, more)
		c, err := New(s)
		if err != nil {
			t.Fatal(err)
		}
		return c.Zones(t.Context())
	}
	got, err := zones(nil)
	var gaps *integrations.Incomplete
	if !errors.As(err, &gaps) || len(got) != 2 || gaps.Reason != "1 of 3 accounts could not be read. locked (333333333333): AWS answered AccessDenied: No." {
		t.Fatalf("got %+v: %v", got, err)
	}
	if !gaps.Unread("arn:aws:route53::333333333333:hostedzone/Z") || gaps.Unread("arn:aws:route53::222222222222:hostedzone/Z") {
		t.Error("only the zones of the locked account are unread")
	}
	i := slices.IndexFunc(got, func(z integrations.Zone) bool {
		return z.ExternalID == "arn:aws:route53::222222222222:hostedzone/Z222222222222"
	})
	if i < 0 || got[i].Name != "shop.example" || got[i].Place != "web (222222222222)" || !slices.Equal(got[i].Nameservers, []string{"ns-1.awsdns-01.org"}) {
		t.Errorf("got %+v", got)
	}
	if got, err := zones(map[string]string{"dns": "Leave out"}); err != nil || len(got) != 0 {
		t.Errorf("got %+v: %v", got, err)
	}
}

func TestRecords(t *testing.T) {
	f := newFake(t)
	s := settings(map[string]string{"accounts": "222222222222", "role": "clm-read", "external_id": "shared", "dns": readZones, "dns_writing": "on"})
	c, err := Kind.Connect(s)
	if err != nil {
		t.Fatal(err)
	}
	w := c.(integrations.RecordWriter)
	z := integrations.Zone{ExternalID: "arn:aws:route53::222222222222:hostedzone/Z222222222222", Name: "shop.example"}
	for i, step := range []struct {
		do    func(context.Context, integrations.Zone, string, string) error
		value string
		want  string
		calls string
	}{
		{w.AddTXT, "one", `"one"`, `CREATE 60 "one"`},
		{w.AddTXT, "one", `"one"`, ``},
		{w.AddTXT, "two", `"one" "two"`, `DELETE 300 "one", CREATE 300 "one" "two"`},
		{w.RemoveTXT, "one", `"two"`, `DELETE 300 "one" "two", CREATE 300 "two"`},
		{w.RemoveTXT, "one", `"two"`, ``},
		{w.RemoveTXT, "two", ``, `DELETE 300 "two"`},
		{w.RemoveTXT, "two", ``, ``},
	} {
		f.changes = nil
		err := step.do(t.Context(), z, "_acme-challenge.shop.example", step.value)
		if err != nil || strings.Join(f.txt, " ") != step.want || strings.Join(f.changes, ", ") != step.calls {
			t.Errorf("step %d: got %v after %q: %v", i, f.txt, f.changes, err)
		}
	}
	f.txt, f.routing = []string{`"theirs"`}, "<SetIdentifier>eu</SetIdentifier><Weight>1</Weight>"
	if err := w.AddTXT(t.Context(), z, "_acme-challenge.shop.example", "one"); err == nil || len(f.txt) != 1 {
		t.Errorf("changed a record with a routing policy: %v", err)
	}

	delete(s, "dns_writing")
	if c, err := Kind.Connect(s); err != nil {
		t.Error(err)
	} else if _, ok := c.(integrations.RecordWriter); ok {
		t.Error("it can write although nobody turned that on")
	}
	if _, err := Kind.Connect(settings(map[string]string{"dns": "Leave out", "dns_writing": "on"})); err == nil {
		t.Error("it cannot write to zones that it does not read")
	}
}

func TestRoute53(t *testing.T) {
	f := newFake(t)
	f.accounts = []obj{{"Id": "111111111111", "Name": "main", "State": "ACTIVE"}, {"Id": "222222222222", "Name": "web", "State": "ACTIVE"}}
	in := map[string]string{"access_key_id": "AKIA111111111111", "secret_access_key": "s"}
	connect := func(more map[string]string) any {
		t.Helper()
		all := maps.Clone(in)
		maps.Copy(all, more)
		s, secret, err := DNSKind.Split(all, nil)
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(s, secret)
		c, err := DNSKind.Connect(s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := connect(nil)
	if _, ok := c.(integrations.DeploymentLister); ok {
		t.Error("it would read certificates too")
	}
	if _, ok := c.(integrations.RecordWriter); ok {
		t.Error("it can write although nobody turned that on")
	}
	if got, err := c.(integrations.ZoneLister).Zones(t.Context()); err != nil || len(got) != 1 || got[0].Name != "shop.example" || got[0].Place != "111111111111" {
		t.Errorf("got %+v: %v", got, err)
	}

	c = connect(map[string]string{"scope": organization, "role": "clm-read", "external_id": "shared", "dns_writing": "on"})
	if _, ok := c.(integrations.DeploymentLister); ok {
		t.Error("it would read certificates too")
	}
	got, err := c.(integrations.ZoneLister).Zones(t.Context())
	i := slices.IndexFunc(got, func(z integrations.Zone) bool { return z.Place == "web (222222222222)" })
	if err != nil || len(got) != 2 || i < 0 {
		t.Fatalf("got %+v: %v", got, err)
	}
	if err := c.(integrations.RecordWriter).AddTXT(t.Context(), got[i], "_acme-challenge.shop.example", "one"); err != nil || !slices.Equal(f.txt, []string{`"one"`}) {
		t.Errorf("got %v: %v", f.txt, err)
	}
	for op := range f.calls {
		if !slices.Contains([]string{"GetCallerIdentity", "AssumeRole", "ListAccounts"}, op) {
			t.Errorf("it needs a permission for %s, which the form does not list", op)
		}
	}
}

func TestInventory(t *testing.T) {
	f := newFake(t)
	home := settings(map[string]string{"scope": inventory, "regions": "us-east-1"})
	if _, _, err := read(t, home); err == nil || !strings.Contains(err.Error(), "ResourceNotFoundException") {
		t.Fatalf("an inventory that was never set up must be an error, got %v", err)
	}

	now := time.Now()
	cert := func(id, name string, ends time.Duration) obj {
		return obj{"Identifier": id, "MaterialType": "X509_CERTIFICATE", "UsageCount": 1, "Identity": obj{"Identifiers": []string{name}},
			"Validity":    obj{"NotBefore": 1, "NotAfter": now.Add(ends).Unix()},
			"X509Details": obj{"IssuanceType": "IMPORTED", "Issuer": "CN=x", "KeyAlgorithm": "RSA_2048", "SerialNumber": "1", "NotBefore": 1, "NotAfter": now.Add(ends).Unix(), "SubjectAlternativeNames": []string{name, "Alt." + name}}}
	}
	holds := func(account, status string, metadata obj) obj {
		metadata["UpdatedAt"] = 1
		return obj{"ResourceArn": "arn:aws:acm:us-east-1:" + account + ":certificate/" + status, "ResourceType": "ACM_CERTIFICATE", "AssociationStatus": status, "IssuanceType": "AMAZON_ISSUED", "Metadata": obj{"AcmCertificate": metadata}}
	}
	f.answers["GetInventoryConfiguration"] = obj{"Configuration": obj{"Status": "ENABLED"}}
	f.answers["SearchInventory"] = obj{"TotalCount": 3, "Certificates": []obj{cert("1", "www.example", 40*day), cert("2", "old.example", -day), cert("dropped", "x.example", day)}}
	f.answers["ListInventoryRelatedResources 1"] = obj{"RelatedResources": []obj{
		holds("222222222222", "CURRENT", obj{"Type": "AMAZON_ISSUED", "Status": "ISSUED", "RenewalEligibility": "ELIGIBLE", "InUseByCount": 1, "RenewalSummary": obj{"RenewalStatus": "PENDING_VALIDATION"}}),
		holds("222222222222", "REPLACED", obj{}),
		holds("333333333333", "CURRENT", obj{"Type": "IMPORTED", "Status": "ISSUED", "RenewalEligibility": "INELIGIBLE"}),
	}}
	f.answers["ListInventoryUsages 1"] = obj{"Usages": []obj{
		{"CertificateIdentifier": "1", "AccountId": "222222222222", "LastObservedAt": 1, "Target": obj{"Arn": "arn:aws:cloudfront::222222222222:distribution/E9"}},
		{"CertificateIdentifier": "1", "AccountId": "222222222222", "Region": "us-east-1", "LastObservedAt": 1, "Target": obj{"ResourceIdentifier": obj{"ResourceType": "HOST", "Value": "web-1"}}},
	}}
	f.answers["ListInventoryRelatedResources 2"] = obj{"RelatedResources": []obj{holds("444444444444", "CURRENT", obj{"Type": "IMPORTED"})}}
	f.answers["ListInventoryUsages 2"] = obj{"Usages": []obj{}}

	found, _, err := read(t, home)
	if err != nil || len(found) != 2 {
		t.Fatalf("got %+v: %v", found, err)
	}
	used, stored := found["arn:aws:acm:us-east-1:222222222222:certificate/CURRENT"], found["arn:aws:acm:us-east-1:333333333333:certificate/CURRENT"]
	if used.Place != "222222222222, us-east-1: CloudFront E9, web-1" || used.Unused || used.Renewal.State != "needs_action" || used.EndsAt == nil || !slices.Equal(used.Names, []string{"www.example", "alt.www.example"}) {
		t.Errorf("got %+v", used)
	}
	if !stored.Unused || stored.Renewal.Automatic {
		t.Errorf("got %+v", stored)
	}

	f.answers["GetInventoryConfiguration"] = obj{"Configuration": obj{"Status": "DISABLED"}}
	if _, _, err := read(t, home); err == nil {
		t.Error("a stopped inventory must not look current")
	}
}

func TestSettings(t *testing.T) {
	for name, more := range map[string]map[string]string{
		"region":             {"regions": "Virginia"},
		"no region":          {"regions": " , "},
		"account":            {"accounts": "123"},
		"half a key":         {"secret_access_key": ""},
		"role ARN":           {"role": "arn:aws:iam::111111111111:role/x"},
		"organization role":  {"scope": organization},
		"scope and accounts": {"scope": organization, "role": "x", "accounts": "111111111111"},
		"inventory regions":  {"scope": inventory},
	} {
		if _, err := New(settings(more)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestSaveFailureStopsTheSync(t *testing.T) {
	f := newFake(t)
	f.add(t, testcert.NewCA(t), "111111111111", "us-east-1", "a.example", 90*day, nil)
	c, err := New(settings(nil))
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("database is down")
	var gaps *integrations.Incomplete
	if _, err := c.Deployments(context.Background(), nil, func(integrations.Deployment) error { return broken }); !errors.Is(err, broken) || errors.As(err, &gaps) {
		t.Errorf("got %v", err)
	}
}
