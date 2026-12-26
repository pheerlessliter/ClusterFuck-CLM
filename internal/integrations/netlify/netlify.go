// Package netlify reads the certificates of sites with a custom domain from
// Netlify. It only reads. Netlify does not share the certificates themselves,
// only what they cover and when they end.
// API reference: https://open-api.netlify.com
package netlify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const version = "v1"

var Kind = integrations.Kind{
	ID:          "netlify",
	Name:        "Netlify",
	Category:    integrations.CategoryEdge,
	APIs:        []integrations.API{{Name: "Netlify", Version: version}},
	Description: "Reads the certificates of sites with a custom domain and shows renewals that are late. It changes nothing in Netlify.",
	Permissions: []integrations.Permission{
		{Name: "Access to the team that owns the sites", Why: "Reads sites and their certificates. Netlify has no read-only tokens, so use a user with as little access as possible."},
	},
	Fields: []integrations.Field{
		{Name: "token", Label: "Personal access token", Secret: true, Help: "Netlify has no read-only tokens. This one can do whatever its user can, so use a user with as little access as possible, and allow access to your SAML team if you have one."},
	},
	Connect: func(s map[string]string) (any, error) {
		return New("https://api.netlify.com/api/"+version, s["token"]), nil
	},
}

// late is how close to its end an automatic certificate must be before its
// renewal counts as overdue. They last 90 days.
const late = 14 * 24 * time.Hour

type Client struct{ rest *rest.Client }

var _ integrations.DeploymentLister = (*Client)(nil)

func New(base, token string) *Client {
	return &Client{&rest.Client{
		System: "Netlify", Base: base,
		Sign:  func(r *http.Request, _ []byte) { r.Header.Set("Authorization", "Bearer "+token) },
		Every: 250 * time.Millisecond, // half of the 500 a minute it allows
		Busy:  time.Minute,
	}}
}

type site struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Domain string `json:"custom_domain"`
}

type certificate struct {
	State     string     `json:"state"`
	Domains   []string   `json:"domains"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (int, error) {
	seen := map[string]bool{}
	for page := 1; ; page++ {
		var sites []site
		if err := c.rest.Call(ctx, "GET", fmt.Sprintf("/sites?per_page=100&page=%d", page), "application/json", nil, &sites); err != nil {
			return 0, fmt.Errorf("sites: %w", err)
		}
		fresh := false
		for _, s := range sites {
			if seen[s.ID] {
				continue
			}
			seen[s.ID], fresh = true, true
			if s.Domain == "" { // served with Netlify's own certificate
				continue
			}
			var cert *certificate
			err := c.rest.Call(ctx, "GET", "/sites/"+url.PathEscape(s.ID)+"/ssl", "application/json", nil, &cert)
			if err != nil && !errors.Is(err, rest.ErrNotFound) {
				return 0, fmt.Errorf("site %s: %w", s.Name, err)
			}
			if err := save(deployment(s, cert, time.Now())); err != nil {
				return 0, err
			}
		}
		if !fresh {
			return 0, nil
		}
	}
}

func deployment(s site, cert *certificate, now time.Time) integrations.Deployment {
	d := integrations.Deployment{ExternalID: s.ID, Name: strings.ToLower(s.Domain), Place: "Site " + s.Name}
	d.Renewal = integrations.Renewal{Automatic: true, State: integrations.RenewalIdle}
	if cert == nil || cert.State == "" {
		d.Renewal.State, d.Renewal.Detail = integrations.RenewalFailed, "Netlify has no certificate for this custom domain."
		return d
	}
	d.Names = cert.Domains
	if cert.ExpiresAt != nil {
		// Netlify does not say who issued it.
		d.Reported = []integrations.Reported{{ExternalID: s.ID, Names: cert.Domains, NotAfter: *cert.ExpiresAt}}
	}
	d.Renewal.Automatic = !strings.Contains(cert.State, "custom")
	switch {
	case d.Renewal.Automatic && cert.ExpiresAt != nil && cert.ExpiresAt.Sub(now) < late:
		d.Renewal.State, d.Renewal.Detail = integrations.RenewalFailed, "The renewal is overdue."
	case cert.State != "issued" && cert.State != "custom":
		d.Renewal.State, d.Renewal.Detail = integrations.RenewalRunning, "Netlify reports the state as "+cert.State+"."
	}
	return d
}
