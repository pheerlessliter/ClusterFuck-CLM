// Package cloudflare reads edge certificates and their renewals from
// Cloudflare. It only reads. Cloudflare does not share the certificates
// themselves, only what they cover and when they end.
// API reference: https://developers.cloudflare.com/api/resources/ssl/subresources/certificate_packs/
package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

var Kind = integrations.Kind{
	ID:          "cloudflare",
	Name:        "Cloudflare",
	Description: "Reads edge certificates in every zone and shows renewals that are stuck. It changes nothing in Cloudflare.",
	Fields: []integrations.Field{
		{Name: "token", Label: "API token", Secret: true, Help: "Give it two permissions: Zone Read, and SSL and Certificates Read. It covers the zones you allow."},
	},
	Connect: func(s map[string]string) (any, error) {
		return New("https://api.cloudflare.com/client/v4", s["token"]), nil
	},
}

type Client struct{ rest *rest.Client }

var _ integrations.DeploymentLister = (*Client)(nil)

func New(base, token string) *Client {
	return &Client{&rest.Client{
		System: "Cloudflare", Base: base,
		Sign: func(r *http.Request, _ []byte) { r.Header.Set("Authorization", "Bearer "+token) },
		// Cloudflare allows a user 1200 requests in five minutes, and going
		// over blocks the dashboard for them too. This uses half.
		Every: 500 * time.Millisecond,
		Busy:  5 * time.Minute,
	}}
}

type zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Type   string `json:"type"`
}

type pack struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"`
	Status       string   `json:"status"`
	Hosts        []string `json:"hosts"`
	ValidityDays int      `json:"validity_days"`
	Certificates []struct {
		Status    string     `json:"status"`
		ExpiresOn *time.Time `json:"expires_on"`
	} `json:"certificates"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"validation_errors"`
}

// all reads every page of a list.
func all[T any](ctx context.Context, c *Client, path, query string) (out []T, err error) {
	for page := 1; ; page++ {
		var answer struct {
			Result []T `json:"result"`
			Info   struct {
				TotalPages int `json:"total_pages"`
			} `json:"result_info"`
		}
		if err := c.rest.Call(ctx, "GET", fmt.Sprintf("%s?per_page=50&page=%d%s", path, page, query), "application/json", nil, &answer); err != nil {
			return nil, err
		}
		out = append(out, answer.Result...)
		if page >= answer.Info.TotalPages {
			return out, nil
		}
	}
}

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (int, error) {
	zones, err := all[zone](ctx, c, "/zones", "")
	if err != nil {
		return 0, fmt.Errorf("zones: %w", err)
	}
	for _, z := range zones {
		if z.Status != "active" { // Cloudflare does not serve it
			continue
		}
		packs, err := all[pack](ctx, c, "/zones/"+url.PathEscape(z.ID)+"/ssl/certificate_packs", "&status=all")
		if err != nil {
			return 0, fmt.Errorf("zone %s: %w", z.Name, err)
		}
		for _, p := range packs {
			if d, ok := deployment(z, p, time.Now()); ok {
				if err := save(d); err != nil {
					return 0, err
				}
			}
		}
	}
	return 0, nil
}

var kinds = map[string]string{
	"universal": "Universal", "advanced": "Advanced", "total_tls": "Total TLS",
	"sni_custom": "Custom", "legacy_custom": "Custom", "mh_custom": "Custom", "keyless": "Keyless",
}

// Packs in these states are not, or not yet, meant to serve visitors.
var unused = []string{
	"deleted", "pending_deletion", "deletion_timed_out", "pending_cleanup", "deactivating", "inactive",
	"staging_deployment", "staging_active", "backup_issued", "holding_deployment",
}

func deployment(z zone, p pack, now time.Time) (d integrations.Deployment, ok bool) {
	if slices.Contains(unused, p.Status) {
		return d, false
	}
	kind := kinds[p.Type]
	if kind == "" {
		kind = p.Type
	}
	d = integrations.Deployment{ExternalID: p.ID, Name: z.Name, Names: p.Hosts, Place: kind + " certificate in zone " + z.Name}
	if len(p.Hosts) > 0 && !slices.Contains(p.Hosts, z.Name) {
		d.Name = p.Hosts[0]
	}
	for _, c := range p.Certificates {
		if c.Status == "active" && c.ExpiresOn != nil && (d.EndsAt == nil || c.ExpiresOn.Before(*d.EndsAt)) {
			d.EndsAt = c.ExpiresOn
		}
	}

	r := &d.Renewal
	r.State = integrations.RenewalIdle
	r.Automatic = slices.Contains([]string{"universal", "advanced", "total_tls"}, p.Type)
	switch {
	case p.Status == "expired":
		r.State, r.Detail = integrations.RenewalFailed, "The certificate has expired."
	case strings.HasSuffix(p.Status, "_timed_out"):
		step := strings.ReplaceAll(strings.TrimSuffix(p.Status, "_timed_out"), "_", " ")
		r.State, r.Detail = integrations.RenewalFailed, "Cloudflare gave up after "+step+" took too long."
	case p.Status == "pending_validation" && z.Type != "full":
		// Cloudflare can only validate by itself where it runs the DNS.
		r.State, r.Detail = integrations.RenewalNeedsAction, "Waiting for the domain to be validated. This zone's DNS is not at Cloudflare, so add the validation record where the DNS is."
	case p.Status == "pending_validation":
		r.State, r.Detail = integrations.RenewalRunning, "Validating the domain."
	case p.Status == "initializing", p.Status == "pending_issuance", p.Status == "pending_deployment":
		r.State, r.Detail = integrations.RenewalRunning, "Issuing and deploying the certificate."
	case r.Automatic && d.EndsAt != nil:
		window := renewalWindow(p.ValidityDays)
		starts := d.EndsAt.Add(-window)
		r.StartsAt = &starts
		if d.EndsAt.Sub(now) < window/2 {
			r.State, r.Detail = integrations.RenewalFailed, "The renewal is overdue."
		}
	}
	// Errors can come from a renewal while the old certificate still works.
	if len(p.Errors) > 0 {
		r.State = integrations.RenewalFailed
		messages := []string{}
		for _, e := range p.Errors {
			messages = append(messages, e.Message)
		}
		r.Detail = "Domain validation failed: " + strings.Join(messages, " ")
	}
	return d, true
}

// renewalWindow is how long before the end Cloudflare starts to renew.
// https://developers.cloudflare.com/ssl/reference/certificate-validity-periods/
func renewalWindow(validityDays int) time.Duration {
	const day = 24 * time.Hour
	switch validityDays {
	case 14:
		return 3 * day
	case 30:
		return 7 * day
	}
	return 30 * day
}
