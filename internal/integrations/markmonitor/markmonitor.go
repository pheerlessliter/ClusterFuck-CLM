// Package markmonitor reads which DNS zones a MarkMonitor account hosts.
//
// The DNS API is described in https://api-public-doc-mm.s3.us-west-2.amazonaws.com/MarkmonitorDnsAPI.pdf
// It does not show what an answer looks like. The token and the pages here
// follow those of MarkMonitor's certificate API, which shares the same sign-in.
package markmonitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const (
	dnsVersion  = "v1"
	authVersion = "v1"
)

var Kind = integrations.Kind{
	ID:          "markmonitor",
	Name:        "MarkMonitor DNS",
	Category:    integrations.CategoryDNS,
	APIs:        []integrations.API{{Name: "DNS", Version: dnsVersion}, {Name: "Sign-in", Version: authVersion}},
	Description: "Reads which DNS zones MarkMonitor hosts, and which of them are not delegated. It never changes anything there.",
	Permissions: []integrations.Permission{
		{Name: "View DNS zones", Why: "Lists your zones. The user needs nothing else."},
		{Name: "API access", Why: "MarkMonitor only gives out an API key when you ask your account representative there for one."},
	},
	Fields: []integrations.Field{
		{Name: "username", Label: "Username", Help: "Use a user just for this, who can only read."},
		{Name: "password", Label: "Password", Secret: true},
		{Name: "api_key", Label: "API key", Secret: true},
	},
	Connect: func(s map[string]string) (any, error) {
		return New("https://api.markmonitor.com", s["username"], s["password"], s["api_key"]), nil
	},
}

const pageSize = 500

type Client struct {
	rest               *rest.Client
	username, password string
	key                string
}

var _ integrations.ZoneLister = (*Client)(nil)

func New(base, username, password, key string) *Client {
	c := &Client{username: username, password: password, key: key}
	c.rest = c.client(base, "")
	return c
}

func (c *Client) client(base, token string) *rest.Client {
	return &rest.Client{
		System: "MarkMonitor", Base: base,
		Sign: func(r *http.Request, _ []byte) {
			r.Header.Set("X-API-Key", c.key)
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
		},
		Every: 650 * time.Millisecond, // 100 requests a minute are allowed
		Busy:  time.Minute,
	}
}

type zone struct {
	ResourceID  string          `json:"resourceId"`
	Name        string          `json:"name"`
	Template    any             `json:"template"`
	NameServers json.RawMessage `json:"nameServers"`
}

func (c *Client) Zones(ctx context.Context) ([]integrations.Zone, error) {
	var session struct {
		Token string `json:"token"`
	}
	login := map[string]string{"username": c.username, "password": c.password}
	if err := c.rest.Call(ctx, "POST", "/auth/"+authVersion+"/auth/authenticate", "application/json", login, &session); err != nil {
		return nil, err
	}
	if session.Token == "" {
		return nil, errors.New("MarkMonitor accepted the sign-in but gave no token")
	}
	signedIn := c.client(c.rest.Base, session.Token) // it lasts for 90 minutes

	var out []integrations.Zone
	seen := map[string]bool{}
	for number := 0; ; number++ {
		var page struct {
			Content *[]zone `json:"content"`
			Page    struct {
				TotalPages int `json:"totalPages"`
			} `json:"page"`
		}
		if err := signedIn.Call(ctx, "GET", fmt.Sprintf("/dns/%s/zone?page=%d&size=%d", dnsVersion, number, pageSize), "application/json", nil, &page); err != nil {
			return nil, err
		}
		// Taking an unexpected answer for an empty one would remove every zone here.
		if page.Content == nil {
			return nil, errors.New("the answer from MarkMonitor has no list of zones")
		}
		fresh := false
		for _, z := range *page.Content {
			if z.ResourceID == "" || z.Name == "" {
				return nil, errors.New("MarkMonitor listed a zone without its ID or name")
			}
			if seen[z.ResourceID] {
				continue
			}
			seen[z.ResourceID], fresh = true, true
			if z.Template == true { // only a pattern for new zones
				continue
			}
			out = append(out, integrations.Zone{
				ExternalID: z.ResourceID, Name: strings.ToLower(strings.TrimSuffix(z.Name, ".")),
				Nameservers: nameservers(z.NameServers), Provider: "MarkMonitor",
			})
		}
		// The page after the last is empty, if it does not say how many there are.
		if !fresh || number+1 == page.Page.TotalPages {
			return out, nil
		}
	}
}

// nameservers returns nil if they are not there as a plain list. Zone.Provider
// then tells whether a zone is in use.
func nameservers(raw json.RawMessage) []string {
	var names []string
	if json.Unmarshal(raw, &names) != nil {
		return nil
	}
	return names
}
