// Package tencent reads the SSL Certificate Service of Tencent Cloud: the
// certificates in one account, how their renewals are going, and what uses
// them. It only reads.
//
// The certificates themselves are left out on purpose. The only call that
// returns one, DescribeCertificateDetail, has a field for the private key too,
// so credentials that may use it could be worth stealing.
// API reference: https://www.tencentcloud.com/document/product/1007/36571
package tencent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const (
	international = "International (tencentcloud.com)"
	china         = "China (cloud.tencent.com)"
)

const version = "2019-12-05"

var Kind = integrations.Kind{
	ID:          "tencent",
	Name:        "Tencent Cloud SSL Certificates",
	Category:    integrations.CategoryCloud,
	APIs:        []integrations.API{{Name: "Tencent Cloud SSL", Version: version}},
	Description: "Reads the certificates in one Tencent Cloud account, what uses them, such as CDN, EdgeOne or a load balancer, and renewals that are stuck. It never asks for private keys, and changes nothing in Tencent Cloud.",
	Permissions: []integrations.Permission{
		{Name: "ssl:DescribeCertificates", Why: "Lists the certificates and their renewals. Prefer this to the preset QcloudSSLReadOnlyAccess, which also covers the call that can return private keys."},
		{Name: "ssl:CreateCertificateBindResourceSyncTask, ssl:DescribeCertificateBindResourceTaskResult, ssl:DescribeCertificateBindResourceTaskDetail", Why: "Finds what uses each certificate. The first one starts a search, and changes nothing."},
	},
	Fields: []integrations.Field{
		{Name: "site", Label: "Where the account is", Options: []string{international, china}, Help: "The site where you sign in to the console. The two have separate accounts."},
		{Name: "secret_id", Label: "SecretId", Help: "From an API key of a CAM sub-user that has only the permissions listed here. For several accounts, add this integration once for each."},
		{Name: "secret_key", Label: "SecretKey", Secret: true},
	},
	Connect: func(s map[string]string) (any, error) {
		base := "https://ssl.intl.tencentcloudapi.com"
		if s["site"] == china {
			base = "https://ssl.tencentcloudapi.com"
		}
		return New(base, s["secret_id"], s["secret_key"]), nil
	},
}

const (
	pageSize = 1000
	batch    = 100 // how many certificates one search takes
)

type Client struct {
	rest *rest.Client
	now  func() time.Time
	// poll is the time between looks at a search, which is given up after
	// patience.
	poll, patience time.Duration
}

var _ integrations.DeploymentLister = (*Client)(nil)

func New(base, id, key string) *Client {
	return &Client{
		rest: &rest.Client{
			System: "Tencent Cloud", Base: base,
			Sign: func(r *http.Request, body []byte) {
				// The action is in the fragment, which is never sent.
				r.Header.Set("X-TC-Action", r.URL.Fragment)
				r.Header.Set("X-TC-Version", version)
				r.Header.Set("X-TC-Language", "en-US")
				sign(r, body, id, key, time.Now())
			},
			Every: 200 * time.Millisecond, // half of the 10 a second it allows for each call
		},
		now: time.Now, poll: 3 * time.Second, patience: 2 * time.Minute,
	}
}

// refused is an error that Tencent Cloud explained.
type refused struct{ Code, Message string }

func (e *refused) Error() string {
	return fmt.Sprintf("Tencent Cloud answered %s: %s", e.Code, strings.TrimSpace(e.Message))
}

// call returns a *refused if Tencent Cloud says no, which it does with a status
// of 200.
func (c *Client) call(ctx context.Context, action string, in, out any) error {
	for attempt := 1; ; attempt++ {
		var answer struct{ Response json.RawMessage }
		if err := c.rest.Call(ctx, http.MethodPost, "/#"+action, "application/json", in, &answer); err != nil {
			return err
		}
		var failure struct{ Error *refused }
		if err := json.Unmarshal(answer.Response, &failure); err != nil {
			return fmt.Errorf("the answer from Tencent Cloud could not be read: %w", err)
		}
		if failure.Error == nil {
			if err := json.Unmarshal(answer.Response, out); err != nil {
				return fmt.Errorf("the answer from Tencent Cloud could not be read: %w", err)
			}
			return nil
		}
		kind, _, _ := strings.Cut(failure.Error.Code, ".")
		if attempt == 4 || kind != "RequestLimitExceeded" && kind != "InternalError" {
			return failure.Error
		}
		if err := wait(ctx, time.Duration(attempt)*c.poll); err != nil {
			return err
		}
	}
}

func wait(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (c *Client) certificates(ctx context.Context) ([]certificate, error) {
	var out []certificate
	seen := map[string]bool{} // a new one moves the rest to later pages
	for offset := 0; ; offset += pageSize {
		var page struct{ Certificates []certificate }
		// The others are CAs that check the certificates of visitors.
		in := map[string]any{"Offset": offset, "Limit": pageSize, "CertificateType": "SVR"}
		if err := c.call(ctx, "DescribeCertificates", in, &page); err != nil {
			return nil, err
		}
		for _, cert := range page.Certificates {
			if !seen[cert.ID] {
				seen[cert.ID] = true
				out = append(out, cert)
			}
		}
		if len(page.Certificates) < pageSize {
			return out, nil
		}
	}
}

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (int, error) {
	certs, err := c.certificates(ctx)
	if err != nil {
		return 0, err
	}
	var issued []string
	for _, cert := range certs {
		if cert.issued() {
			issued = append(issued, cert.ID)
		}
	}
	users := map[string]use{}
	var why error // the first reason why something is missing
	for ids := range slices.Chunk(issued, batch) {
		err := c.search(ctx, ids, users)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if why == nil {
			why = err
		}
	}

	now := c.now()
	next := renewals(certs)
	kept := map[string]bool{} // not saved, but not known to be gone either
	unknown := 0
	for _, cert := range certs {
		u, found := users[cert.ID]
		if cert.issued() && (!found || u.partial) {
			unknown++
		}
		if ended := cert.issued() && !cert.Ends.After(now); ended && len(u.names) == 0 || !cert.issued() && cert.gaveUp() {
			// A leftover, unless something may still use it.
			kept[cert.ID] = ended && (!found || u.partial)
			continue
		}
		if err := save(cert.deployment(u, found, next[cert.ID], now)); err != nil {
			return 0, err
		}
	}
	if unknown == 0 {
		return 0, nil
	}
	if why == nil {
		why = errors.New("Tencent Cloud's search left some out")
	}
	return 0, &integrations.Incomplete{
		Reason: fmt.Sprintf("What uses %d of %d certificates could not be read in full. %s.", unknown, len(issued), strings.TrimSuffix(why.Error(), ".")),
		Unread: func(externalID string) bool { return kept[externalID] },
	}
}
