// Package ctlogs finds certificates in the public Certificate Transparency logs,
// where CAs record every certificate that browsers should trust. It searches them
// with Cert Spotter by SSLMate, because the logs themselves cannot be searched.
// API reference: https://sslmate.com/help/reference/ct_search_api_v1
package ctlogs

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const version = "v1"

var Kind = integrations.Kind{
	ID:          "ctlogs",
	Name:        "Certificate Transparency",
	Category:    integrations.CategoryMonitoring,
	APIs:        []integrations.API{{Name: "Cert Spotter", Version: version}},
	Description: "Finds every public certificate that any CA issued for your domains, from the public logs. It searches them with Cert Spotter by SSLMate, which gets to see the domains you list.",
	Permissions: []integrations.Permission{
		{Name: "None", Why: "The logs are public, so this works without an account."},
	},
	Fields: []integrations.Field{
		{Name: "domains", Label: "Domains to watch", Lines: true, Help: "One on each line. Subdomains are included, so example.com also finds www.example.com."},
		{Name: "api_key", Label: "Cert Spotter API key", Secret: true, Optional: true, Help: "Only needed for more searches per hour. Without it, a long list of domains can take several hours to go through. Get one at sslmate.com."},
	},
	Rare: 6 * time.Hour,
	Connect: func(s map[string]string) (any, error) {
		domains, err := parse(s["domains"])
		if err != nil {
			return nil, err
		}
		return New("https://api.certspotter.com/"+version, s["api_key"], domains), nil
	},
}

// refill is how long to wait if Cert Spotter does not say. Its limits are per hour.
const refill = 15 * time.Minute

type Client struct {
	rest    *rest.Client
	domains []string
	more    bool // whether the last answer said that others follow
}

var _ integrations.LogWatcher = (*Client)(nil)

func New(base, key string, domains []string) *Client {
	c := &Client{domains: domains}
	c.rest = &rest.Client{
		System: "Cert Spotter", Base: base,
		Sign: func(r *http.Request, _ []byte) {
			if key != "" {
				r.Header.Set("Authorization", "Bearer "+key)
			}
		},
		Every: time.Second, // the free plan allows 75 a minute
		Leave: true,
		Open:  true,
		// Asking for a page that is not there would count against the limit.
		Head: func(h http.Header) { c.more = !strings.Contains(h.Get("Link"), `results="false"`) },
	}
	return c
}

// parse reads a list of domains. It leaves out those that another one includes.
func parse(text string) ([]string, error) {
	var all []string
	for _, entry := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;", r) }) {
		name := strings.TrimSuffix(strings.TrimPrefix(entry, "*."), ".")
		domain, err := idna.Lookup.ToASCII(name)
		if err != nil || !strings.Contains(domain, ".") || strings.ContainsAny(domain, "/:@*") {
			return nil, fmt.Errorf("%q is not a domain, such as example.com", entry)
		}
		if suffix, icann := publicsuffix.PublicSuffix(domain); icann && suffix == domain {
			return nil, fmt.Errorf("%q is shared by everyone who registers a domain under it", entry)
		}
		all = append(all, domain)
	}
	if len(all) == 0 {
		return nil, errors.New("enter at least one domain")
	}
	slices.Sort(all)
	all = slices.Compact(all)
	return slices.DeleteFunc(slices.Clone(all), func(d string) bool {
		return slices.ContainsFunc(all, func(parent string) bool { return strings.HasSuffix(d, "."+parent) })
	}), nil
}

func (c *Client) Watched() []string { return c.domains }

type issuance struct {
	ID         string `json:"id"`
	DER        []byte `json:"cert_der"` // the precertificate if the certificate is not known
	Revoked    *bool  `json:"revoked"`
	Revocation *struct {
		Time *time.Time `json:"time"`
	} `json:"revocation"`
}

func (c *Client) Logged(ctx context.Context, domain, position string) (integrations.LogPage, error) {
	q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"cert_der", "revocation"}}
	if position != "" {
		q.Set("after", position)
	}
	var page []issuance
	err := c.rest.Call(ctx, "GET", "/issuances?"+q.Encode(), "application/json", nil, &page)
	switch status := rest.Status(err); {
	case status == http.StatusTooManyRequests:
		wait := rest.RetryAfter(err)
		if wait <= 0 {
			wait = refill
		}
		return integrations.LogPage{}, &integrations.Busy{Reason: "The search limit of Cert Spotter is used up for now.", For: wait}
	case status == http.StatusBadRequest && position != "":
		// It no longer knows the position. Reading everything again does no harm.
		return c.Logged(ctx, domain, "")
	case err != nil:
		return integrations.LogPage{}, err
	}
	out := integrations.LogPage{Next: position, More: len(page) > 0 && c.more}
	for _, i := range page {
		out.Next = i.ID
		l := integrations.Logged{}
		if cert, err := x509.ParseCertificate(i.DER); err == nil {
			l.X509, l.Precertificate = cert, isPrecertificate(cert)
		}
		if i.Revoked != nil && *i.Revoked {
			at := time.Now()
			if i.Revocation != nil && i.Revocation.Time != nil {
				at = *i.Revocation.Time
			}
			l.RevokedAt = &at
		}
		out.Found = append(out.Found, l)
	}
	return out, nil
}

// poison marks a precertificate, so that nothing accepts it (RFC 6962, section 3.1).
var poison = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}

func isPrecertificate(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(poison) {
			return true
		}
	}
	return false
}
