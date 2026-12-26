// Package ns1 reads which DNS zones an IBM NS1 Connect account hosts, and can
// write validation records in them. The format follows https://github.com/ns1/ns1-go
package ns1

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const version = "v1"

var Kind = integrations.Kind{
	ID:          "ns1",
	Name:        "IBM NS1 Connect",
	Category:    integrations.CategoryDNS,
	APIs:        []integrations.API{{Name: "NS1", Version: version}},
	Description: "Reads which DNS zones the account hosts, so that each domain shows where its records live. It can prove to a CA that a domain is yours, once you turn that on.",
	Permissions: []integrations.Permission{
		{Name: "View zones", Why: "Lists the zones that the account hosts."},
		{Name: "Manage zones", Why: "Adds and removes validation records.", When: "you turn on validation records"},
	},
	Fields: []integrations.Field{
		{Name: "api_key", Label: "API key", Secret: true, Help: "It only needs permission to view zones, and to manage them if it may write validation records."},
		integrations.WritingField,
	},
	Connect: func(s map[string]string) (any, error) {
		c := New("https://api.nsone.net/"+version, s["api_key"])
		if s[integrations.WritingSetting] == integrations.WritingOn {
			return Writer{c}, nil
		}
		return c, nil
	},
}

type Client struct{ rest *rest.Client }

var _ integrations.ZoneLister = (*Client)(nil)

func New(base, key string) *Client {
	return &Client{&rest.Client{
		System: "NS1", Base: base,
		Sign:  func(r *http.Request, _ []byte) { r.Header.Set("X-NSONE-Key", key) },
		Every: 250 * time.Millisecond,
		Busy:  time.Minute,
	}}
}

func (c *Client) Zones(ctx context.Context) ([]integrations.Zone, error) {
	var out []integrations.Zone
	seen := map[string]bool{}
	for after := ""; ; {
		path := "/zones?limit=1000"
		if after != "" {
			path += "&after=" + url.QueryEscape(after)
		}
		var page []struct {
			ID         string   `json:"id"`
			Zone       string   `json:"zone"`
			DNSServers []string `json:"dns_servers"`
		}
		if err := c.rest.Call(ctx, "GET", path, "application/json", nil, &page); err != nil {
			return nil, err
		}
		// Stops on an empty page, and if NS1 ever ignores "after".
		fresh := false
		for _, z := range page {
			if seen[z.ID] {
				continue
			}
			seen[z.ID], fresh = true, true
			after = z.Zone
			out = append(out, integrations.Zone{ExternalID: z.ID, Name: strings.ToLower(z.Zone), Nameservers: z.DNSServers})
		}
		if !fresh {
			return out, nil
		}
	}
}
