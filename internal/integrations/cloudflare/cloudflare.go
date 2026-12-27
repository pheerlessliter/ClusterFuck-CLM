// Package cloudflare reads edge certificates and their renewals from
// Cloudflare, and the DNS zones that it hosts. For certificates, it only reads. Cloudflare does not share the certificates
// themselves, only what they cover and when they end.
// API reference: https://developers.cloudflare.com/api/resources/ssl/subresources/certificate_packs/
package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

var Kind = integrations.Kind{
	ID:          "cloudflare",
	Name:        "Cloudflare SSL/TLS",
	Category:    integrations.CategoryEdge,
	APIs:        []integrations.API{{Name: "Cloudflare", Version: version}},
	Description: "Reads edge certificates in every zone and shows renewals that are stuck. Works for partial zones too, with their DNS elsewhere. It changes nothing in Cloudflare.",
	Permissions: []integrations.Permission{
		{Name: "Zone: Zone: Read", Why: "Lists your zones."},
		{Name: "Zone: SSL and Certificates: Read", Why: "Reads the edge certificates in each zone."},
	},
	Fields: []integrations.Field{
		{Name: "token", Label: "API token", Secret: true, Help: "It covers the zones you choose under Zone Resources. For zones in several accounts, choose All zones."},
	},
	Connect: func(s map[string]string) (any, error) {
		return New(api, s["token"]), nil
	},
}

const (
	version = "v4"
	api     = "https://api.cloudflare.com/client/" + version
)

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
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Type    string `json:"type"`
	Account struct {
		Name string `json:"name"`
	} `json:"account"`
	NameServers       []string `json:"name_servers"`
	VanityNameServers []string `json:"vanity_name_servers"`
}

type pack struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"`
	Status       string   `json:"status"`
	Hosts        []string `json:"hosts"`
	ValidityDays int      `json:"validity_days"`
	Certificates []struct {
		ID        string     `json:"id"`
		Status    string     `json:"status"`
		Hosts     []string   `json:"hosts"`
		Issuer    string     `json:"issuer"`
		Signature string     `json:"signature"` // such as ECDSAWithSHA256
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

func (c *Client) zones(ctx context.Context) ([]zone, error) {
	zones, err := all[zone](ctx, c, "/zones", "")
	if err != nil {
		return nil, fmt.Errorf("zones: %w", err)
	}
	if len(zones) == 0 {
		// "Healthy" with nothing in it would hide a token that covers no zones.
		return nil, errors.New("the token cannot see any zones. Check that it has the permission Zone Read, and which zones it covers")
	}
	return zones, nil
}

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (int, error) {
	zones, err := c.zones(ctx)
	if err != nil {
		return 0, err
	}
	read := 0
	unread := map[string]string{} // from the zone's ID to its name
	var why error
	for _, z := range zones {
		if z.Status != "active" { // Cloudflare does not serve it
			continue
		}
		packs, err := all[pack](ctx, c, "/zones/"+url.PathEscape(z.ID)+"/ssl/certificate_packs", "&status=all")
		if err != nil {
			// A token can have other permissions in some zones or accounts.
			if s := rest.Status(err); s != http.StatusForbidden && !errors.Is(err, rest.ErrNotFound) {
				return 0, fmt.Errorf("zone %s: %w", z.Name, err)
			}
			unread[z.ID] = z.Name
			why = err
			continue
		}
		read++
		for _, p := range packs {
			if d, ok := deployment(z, p, time.Now()); ok {
				if leftover(p, packs) {
					d.Unused = true
					d.Renewal.Detail = "Cloudflare gave up on this one, but other certificates in the zone cover all of its names."
				}
				if err := save(d); err != nil {
					return 0, err
				}
			}
		}
	}
	if len(unread) == 0 {
		return 0, nil
	}
	if read == 0 {
		return 0, fmt.Errorf("no zone could be read: %w", why)
	}
	names := slices.Sorted(maps.Values(unread))
	list := strings.Join(names[:min(len(names), 5)], ", ")
	if more := len(names) - 5; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return 0, &integrations.Incomplete{
		Reason: fmt.Sprintf("%d of %d zones could not be read: %s. Check that the token has the permission SSL and Certificates Read there.", len(unread), read+len(unread), list),
		Unread: func(externalID string) bool {
			zone, _, _ := strings.Cut(externalID, "/")
			_, failed := unread[zone]
			return failed
		},
	}
}

// ends is when the first of the certificates that a pack serves ends, or nil
// if it has none.
func (p pack) ends() (at *time.Time) {
	for _, c := range p.Certificates {
		if c.Status == "active" && c.ExpiresOn != nil && (at == nil || c.ExpiresOn.Before(*at)) {
			at = c.ExpiresOn
		}
	}
	return at
}

// reported describes the certificates that a pack serves. There is often one
// for ECDSA and one for RSA.
func (p pack) reported() (out []integrations.Reported) {
	for _, c := range p.Certificates {
		if c.Status != "active" || c.ExpiresOn == nil {
			continue
		}
		r := integrations.Reported{ExternalID: c.ID, Names: c.Hosts, Issuer: certs.ReadableIssuer(c.Issuer), SignatureAlgorithm: c.Signature, NotAfter: *c.ExpiresOn}
		if len(r.Names) == 0 {
			r.Names = p.Hosts
		}
		if slices.Contains(automatic, p.Type) {
			// The CAs that Cloudflare uses sign each kind of key with their own.
			// An uploaded certificate can come from anywhere.
			switch signature := strings.ToUpper(c.Signature); {
			case strings.Contains(signature, "ECDSA"):
				r.KeyType = "ECDSA"
			case strings.Contains(signature, "RSA"):
				r.KeyType = "RSA"
			}
		}
		if p.ValidityDays > 0 {
			starts := c.ExpiresOn.AddDate(0, 0, -p.ValidityDays)
			r.NotBefore = &starts
		}
		out = append(out, r)
	}
	return out
}

// leftover tells whether a pack is an attempt that never led to a certificate,
// while others in the same zone serve all of its names. Cloudflare keeps
// listing those.
func leftover(p pack, all []pack) bool {
	if !strings.HasSuffix(p.Status, "_timed_out") || p.ends() != nil || len(p.Hosts) == 0 {
		return false
	}
	served := map[string]bool{}
	for _, other := range all {
		if end := other.ends(); other.Status == "active" && end != nil && end.After(time.Now()) {
			for _, h := range other.Hosts {
				served[strings.ToLower(h)] = true
			}
		}
	}
	return !slices.ContainsFunc(p.Hosts, func(h string) bool {
		h = strings.ToLower(h)
		_, parent, _ := strings.Cut(h, ".")
		return !served[h] && !served["*."+parent] // a wildcard covers one label
	})
}

var kinds = map[string]string{
	"universal": "Universal", "advanced": "Advanced", "total_tls": "Total TLS",
	"sni_custom": "Custom", "legacy_custom": "Custom", "mh_custom": "Custom", "keyless": "Keyless",
}

// Cloudflare gets and renews these by itself.
var automatic = []string{"universal", "advanced", "total_tls"}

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
	d = integrations.Deployment{ExternalID: z.ID + "/" + p.ID, Name: z.Name, Names: p.Hosts, Place: kind + " certificate in zone " + z.Name, Reported: p.reported()}
	if len(p.Hosts) > 0 && !slices.Contains(p.Hosts, z.Name) {
		d.Name = p.Hosts[0]
	}

	r := &d.Renewal
	r.State = integrations.RenewalIdle
	r.Automatic = slices.Contains(automatic, p.Type)
	switch {
	case p.Status == "expired":
		r.State, r.Detail = integrations.RenewalFailed, "The certificate has expired."
	case strings.HasSuffix(p.Status, "_timed_out"):
		step := strings.ReplaceAll(strings.TrimSuffix(p.Status, "_timed_out"), "_", " ")
		r.State, r.Detail = integrations.RenewalFailed, "Cloudflare gave up after "+step+" took too long."
		if p.ends() == nil {
			r.Detail += " It never got a certificate, and no other in this zone covers all of its names."
		}
		if z.Type == "partial" {
			// https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/enable-universal-ssl/
			r.Detail += " This zone's DNS is not at Cloudflare, so check there that the names point to Cloudflare or have its validation records."
		}
	case p.Status == "pending_validation" && z.Type != "full":
		// Cloudflare can only validate by itself where it runs the DNS.
		r.State, r.Detail = integrations.RenewalNeedsAction, "Waiting for the domain to be validated. This zone's DNS is not at Cloudflare, so add the validation record where the DNS is."
	case p.Status == "pending_validation":
		r.State, r.Detail = integrations.RenewalRunning, "Validating the domain."
	case p.Status == "initializing", p.Status == "pending_issuance", p.Status == "pending_deployment":
		r.State, r.Detail = integrations.RenewalRunning, "Issuing and deploying the certificate."
	case r.Automatic && p.ends() != nil:
		window := renewalWindow(p.ValidityDays)
		starts := p.ends().Add(-window)
		r.StartsAt = &starts
		if p.ends().Sub(now) < window/2 {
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
