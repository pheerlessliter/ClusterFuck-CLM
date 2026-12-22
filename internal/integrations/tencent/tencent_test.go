package tencent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

type obj = map[string]any

// The expected signature comes from Tencent Cloud's own SDK.
func TestSign(t *testing.T) {
	body := []byte(`{"Limit":1}`)
	r := httptest.NewRequest("POST", "http://127.0.0.1:46271/#DescribeCertificates", nil)
	r.Header.Set("Content-Type", "application/json")
	sign(r, body, "id-example", "key-example", time.Unix(1797976813, 0))
	want := "TC3-HMAC-SHA256 Credential=id-example/2026-12-22/ssl/tc3_request, SignedHeaders=content-type;host, Signature=79b5537668d8efd4a4f065bf185cdb45e1014ad76094a01cb418b9933c4f730c"
	if got := r.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// fake answers each action with the next of its answers, and repeats the last.
type fake struct {
	t       *testing.T
	answers map[string][]any
	asked   []string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	action := r.Header.Get("X-TC-Action")
	var in obj
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !strings.HasPrefix(r.Header.Get("Authorization"), "TC3-") || r.Header.Get("X-TC-Version") != "2019-12-05" {
		f.t.Errorf("%s: bad request: %v %v", action, in, err)
	}
	f.asked = append(f.asked, action)
	if action == "DescribeCertificates" && in["CertificateType"] != "SVR" {
		f.t.Error("asked for CAs too")
	}
	all := f.answers[action]
	if len(all) == 0 {
		json.NewEncoder(w).Encode(obj{"Response": obj{"Error": obj{"Code": "AuthFailure.UnauthorizedOperation", "Message": "not authorized to " + action + "."}, "RequestId": "r"}})
		return
	}
	if len(all) > 1 {
		f.answers[action] = all[1:]
	}
	json.NewEncoder(w).Encode(obj{"Response": all[0]})
}

func start(t *testing.T, answers map[string][]any) (*fake, *Client) {
	f := &fake{t: t, answers: answers}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	c := New(server.URL, "id", "key")
	c.rest.Every, c.poll, c.patience = 0, time.Millisecond, 50*time.Millisecond
	return f, c
}

func list(c *Client) (map[string]integrations.Deployment, error) {
	got := map[string]integrations.Deployment{}
	_, err := c.Deployments(context.Background(), nil, func(d integrations.Deployment) error { got[d.ExternalID] = d; return nil })
	return got, err
}

func in(d time.Duration) string { return time.Now().Add(d).In(beijing).Format(time.DateTime) }

const day = 24 * time.Hour

func cert(id string, end time.Duration, more obj) obj {
	c := obj{"CertificateId": id, "OwnerUin": "100001", "From": "upload", "Domain": id + ".example", "SubjectAltName": []string{id + ".example"},
		"Status": 1, "CertBeginTime": in(-day), "CertEndTime": in(end), "AutoRenewFlag": 0, "HostingStatus": -1, "CertificateExtra": obj{}}
	for k, v := range more {
		c[k] = v
	}
	return c
}

func order(id string, status int, more obj) obj {
	c := obj{"CertificateId": id, "OwnerUin": "100001", "From": "trustasia", "Domain": id + ".example", "Status": status, "CertBeginTime": nil, "CertEndTime": nil, "CertificateExtra": nil}
	for k, v := range more {
		c[k] = v
	}
	return c
}

func found1(task string, resources ...obj) obj {
	return obj{"TaskId": task, "Status": 1, "Error": nil, "BindResourceResult": resources}
}

func resource(kind, region string, n int) obj {
	return obj{"ResourceType": kind, "BindResourceRegionResult": []obj{{"Region": region, "TotalCount": n}}}
}

func tasks(ids ...string) obj {
	var out []obj
	for _, id := range ids {
		out = append(out, obj{"CertId": id, "TaskId": "t-" + id})
	}
	return obj{"CertTaskIds": out}
}

func TestDeployments(t *testing.T) {
	f, c := start(t, map[string][]any{
		"DescribeCertificates": {
			obj{"Error": obj{"Code": "RequestLimitExceeded", "Message": "slow down"}}, // tried again
			obj{"TotalCount": 4, "Certificates": []obj{
				cert("shop", 0, obj{"Domain": "Shop.example", "SubjectAltName": []string{"Shop.example", "www.shop.example"}, "ProductZhName": "Some CA", "EncryptAlgorithm": "ECC 256",
					"CertBeginTime": "2098-01-01 08:00:0", "CertEndTime": "2099-01-01 07:59:59"}),
				cert("idle", 90*day, obj{"EncryptAlgorithm": "svr"}),
				cert("ended", -day, nil),
				order("refused", statusRefused, nil),
				order("new", 0, obj{"StatusMsg": "PENDING-DCV", "VerifyType": "DNS"}),
			}},
		},
		"CreateCertificateBindResourceSyncTask": {tasks("shop", "idle", "ended")},
		"DescribeCertificateBindResourceTaskResult": {
			obj{"SyncTaskBindResourceResult": []obj{{"TaskId": "t-shop", "Status": 0}, found1("t-idle", resource("cdn", "", 0))}},
			obj{"SyncTaskBindResourceResult": []obj{found1("t-shop", resource("cdn", "", 2), resource("clb", "ap-guangzhou", 1), resource("tcb", "ap-shanghai", 1), resource("new", "", 5)), found1("t-ended")}},
		},
		"DescribeCertificateBindResourceTaskDetail": {obj{
			"CDN":    []obj{{"TotalCount": 2, "InstanceList": []obj{{"Domain": "www.shop.example"}, {"Domain": "shop.example"}}}},
			"CLB":    []obj{{"Region": "ap-guangzhou", "TotalCount": 1, "InstanceList": []obj{{"LoadBalancerId": "lb-1", "LoadBalancerName": "front"}}}},
			"TCB":    []obj{{"Region": "ap-shanghai", "Environments": []obj{{"Environment": obj{"ID": "env-1", "Name": ""}}}}},
			"Status": 1,
		}},
	})
	got, err := list(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	d := got["shop"]
	if want := "Account 100001: CDN shop.example, CDN www.shop.example, CloudBase env-1 in ap-shanghai, 2 more"; d.Place != want {
		t.Errorf("got  %s\nwant %s", d.Place, want)
	}
	if d.Unused || d.Name != "shop.example" || !slices.Equal(d.Names, []string{"shop.example", "www.shop.example"}) {
		t.Errorf("got %+v", d)
	}
	// The API gives Beijing time.
	if r := d.Reported[0]; r.Issuer != "Some CA" || r.KeyType != "ECDSA" || !r.NotAfter.Equal(time.Date(2098, 12, 31, 23, 59, 59, 0, time.UTC)) || !r.NotBefore.Equal(time.Date(2098, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("got %+v", r)
	}
	if d := got["idle"]; !d.Unused || d.Place != "Account 100001" || d.Reported[0].KeyType != "" {
		t.Errorf("got %+v", d)
	}
	if d := got["new"]; !d.Unused || len(d.Reported) != 0 || d.Renewal.State != integrations.RenewalNeedsAction || !strings.Contains(d.Renewal.Detail, "DNS record") {
		t.Errorf("got %+v", d)
	}
	if slices.Contains(f.asked, "DescribeCertificateDetail") {
		t.Error("asked for a private key")
	}
	if n := len(slices.DeleteFunc(f.asked, func(a string) bool { return a != "DescribeCertificateBindResourceTaskDetail" })); n != 1 {
		t.Errorf("asked for details %d times", n)
	}
}

func TestPages(t *testing.T) {
	full := make([]obj, pageSize)
	for i := range full {
		full[i] = order("same", 0, nil)
	}
	_, c := start(t, map[string][]any{"DescribeCertificates": {obj{"Certificates": full}, obj{"Certificates": []obj{order("same", 0, nil), order("last", 0, nil)}}}})
	if got, err := list(c); err != nil || len(got) != 2 {
		t.Fatalf("got %d, %v", len(got), err)
	}
}

func TestGaps(t *testing.T) {
	certs := obj{"Certificates": []obj{cert("live", 60*day, nil), cert("ended", -day, nil)}}
	both := tasks("live", "ended")
	for name, test := range map[string]struct {
		answers map[string][]any
		reason  string
		place   string
	}{
		"no permission to search": {map[string][]any{}, "UnauthorizedOperation", "could not find out"},
		"never finishes": {map[string][]any{
			"CreateCertificateBindResourceSyncTask":     {both},
			"DescribeCertificateBindResourceTaskResult": {obj{"SyncTaskBindResourceResult": []obj{{"TaskId": "t-live", "Status": 0}}}},
		}, "too long", "could not find out"},
		"fails": {map[string][]any{
			"CreateCertificateBindResourceSyncTask": {both},
			"DescribeCertificateBindResourceTaskResult": {obj{"SyncTaskBindResourceResult": []obj{
				{"TaskId": "t-live", "Status": 2, "Error": obj{"Code": "FailedOperation.RoleNotFoundAuthorization", "Message": "Authorize the role."}}, {"TaskId": "t-ended", "Status": 2}}}},
		}, "search failed", "could not find out"},
		"no details": {map[string][]any{
			"CreateCertificateBindResourceSyncTask":     {both},
			"DescribeCertificateBindResourceTaskResult": {obj{"SyncTaskBindResourceResult": []obj{found1("t-live", resource("clb", "ap-tokyo", 4)), {"TaskId": "t-ended", "Status": 2}}}},
		}, "", "load balancer (4)"},
		"left out": {map[string][]any{
			"CreateCertificateBindResourceSyncTask":     {tasks("live")},
			"DescribeCertificateBindResourceTaskResult": {obj{"SyncTaskBindResourceResult": []obj{found1("t-live")}}},
		}, "1 of 2", "Account 100001"},
	} {
		t.Run(name, func(t *testing.T) {
			test.answers["DescribeCertificates"] = []any{certs}
			_, c := start(t, test.answers)
			got, err := list(c)
			var gap *integrations.Incomplete
			if !errors.As(err, &gap) || !strings.Contains(gap.Reason, test.reason) {
				t.Fatalf("got %v", err)
			}
			// What has ended is not new, but it could still be in use.
			if len(got) != 1 || !strings.Contains(got["live"].Place, test.place) || got["live"].Unused != (name == "left out") {
				t.Errorf("got %+v", got)
			}
			if !gap.Unread("ended") || gap.Unread("gone") {
				t.Error("the ended one should stay, and one that is gone should not")
			}
		})
	}

	_, c := start(t, nil)
	var gap *integrations.Incomplete
	if _, err := list(c); err == nil || errors.As(err, &gap) || !strings.Contains(err.Error(), "UnauthorizedOperation") {
		t.Errorf("got %v", err)
	}
}

func TestRenewals(t *testing.T) {
	hosted := obj{"AutoRenewFlag": 1, "HostingStatus": 0, "From": "trustasia"}
	with := func(base obj, more obj) obj {
		out := obj{}
		for _, m := range []obj{base, more} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	renews := obj{"CertificateExtra": obj{"OriginCertificateId": "old"}}
	for name, test := range map[string]struct {
		old       obj
		next      obj // renews it
		unused    bool
		state     integrations.RenewalState
		automatic bool
		detail    string
	}{
		"hosted":                {old: cert("old", 60*day, hosted), state: "idle", automatic: true},
		"hosted, late":          {old: cert("old", 5*day, hosted), state: "failed", automatic: true, detail: "overdue"},
		"renewed, not placed":   {old: cert("old", 60*day, obj{"AutoRenewFlag": 1, "From": "trustasia"}), state: "idle", detail: "hosting is off"},
		"uploaded":              {old: cert("old", 5*day, nil), state: "idle", detail: "was uploaded"},
		"revoked":               {old: cert("old", 60*day, obj{"Status": statusRevoked}), state: "failed", detail: "was revoked"},
		"order waits for proof": {old: cert("old", 60*day, hosted), next: order("next", 0, with(renews, obj{"StatusMsg": "PENDING-DCV", "VerifyType": "FILE"})), state: "needs_action", automatic: true, detail: "Put up the file"},
		"order proves itself":   {old: cert("old", 60*day, hosted), next: order("next", 0, with(renews, obj{"StatusMsg": "PENDING-DCV", "VerifyType": "DNS_AUTO"})), state: "running", automatic: true},
		"order refused":         {old: cert("old", 60*day, hosted), next: order("next", statusRefused, with(renews, obj{"StatusMsg": "CA said no."})), state: "failed", automatic: true, detail: "canceled: CA said no."},
		"ready, hosted":         {old: cert("old", 20*day, hosted), next: cert("next", 90*day, renews), state: "running", automatic: true},
		"ready, hosted, late":   {old: cert("old", 5*day, hosted), next: cert("next", 90*day, renews), state: "failed", automatic: true, detail: "overdue"},
		"ready, by hand":        {old: cert("old", 20*day, nil), next: cert("next", 90*day, renews), state: "needs_action", detail: "Put the new one"},
		"ready, linked forward": {old: cert("old", 20*day, obj{"HasRenewOrder": "next"}), next: cert("next", 90*day, nil), state: "needs_action"},
		"replaced":              {old: cert("old", 20*day, nil), next: cert("next", 90*day, renews), unused: true, state: "idle", detail: "renewed as next"},
	} {
		t.Run(name, func(t *testing.T) {
			certs := []obj{test.old}
			if test.next != nil {
				certs = append(certs, test.next)
			}
			uses := found1("t-old", resource("cdn", "", 1))
			if test.unused {
				uses = found1("t-old")
			}
			_, c := start(t, map[string][]any{
				"DescribeCertificates":                      {obj{"Certificates": certs}},
				"CreateCertificateBindResourceSyncTask":     {tasks("old", "next")},
				"DescribeCertificateBindResourceTaskResult": {obj{"SyncTaskBindResourceResult": []obj{uses, found1("t-next")}}},
				"DescribeCertificateBindResourceTaskDetail": {obj{"CDN": []obj{{"InstanceList": []obj{{"Domain": "a.example"}}}}}},
			})
			got, err := list(c)
			if err != nil {
				t.Fatal(err)
			}
			if r := got["old"].Renewal; r.State != test.state || r.Automatic != test.automatic || !strings.Contains(r.Detail, test.detail) {
				t.Errorf("got %+v", r)
			}
		})
	}
}
