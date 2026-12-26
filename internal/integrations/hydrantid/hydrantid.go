// Package hydrantid reads certificates and domain validations from HydrantID
// Account Certificate Manager. It also requests certificates, if that is turned on.
// API reference: https://acm.hydrantid.com/api/v2/swagger/
package hydrantid

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const version = "v2"

var servers = map[string]string{
	"production": "https://acm.hydrantid.com/api/" + version,
	"staging":    "https://acm-stage.hydrantid.com/api/" + version,
}

var Kind = integrations.Kind{
	ID:          "hydrantid",
	Name:        "HydrantID",
	Category:    integrations.CategoryCA,
	APIs:        []integrations.API{{Name: "HydrantID ACM", Version: version}},
	CA:          func(map[string]string) string { return "IdenTrust" },
	Description: "Reads issued certificates, revocations and domain validation dates. Can also request and renew certificates.",
	Permissions: []integrations.Permission{
		{Name: "View certificates and domains", Why: "The key can do what its user can, so use a user who can only read."},
		{Name: "Request certificates", Why: "For new certificates and renewals.", When: "you turn on requests"},
	},
	Fields: []integrations.Field{
		{Name: "environment", Label: "Environment", Options: []string{"production", "staging"}},
		{Name: "keyId", Label: "API key ID", Help: "Create a key under your user in HydrantID. It sees what that user can see."},
		{Name: "key", Label: "API key secret", Secret: true},
		integrations.IssuingField,
	},
	Connect: func(s map[string]string) (any, error) {
		c, err := New(servers[s["environment"]], s["keyId"], s["key"])
		if err != nil || s[integrations.IssuingSetting] != integrations.IssuingOn {
			return c, err
		}
		return issuer{c}, nil
	},
}

const (
	pageSize = 200
	// Certificates that ended longer ago than this are history, not inventory.
	keepExpired = 30 * 24 * time.Hour
)

type Client struct{ rest *rest.Client }

var (
	_ integrations.CertificateLister = (*Client)(nil)
	_ integrations.DomainLister      = (*Client)(nil)
)

func New(base, id, key string) (*Client, error) {
	if strings.ContainsAny(id, "\"\\\r\n") {
		return nil, errors.New("the API key ID contains characters that are not allowed")
	}
	return &Client{&rest.Client{System: "HydrantID", Base: base, Sign: func(r *http.Request, body []byte) {
		r.Header.Set("Authorization", hawkHeader(id, key, r.Method, r.URL, r.Header.Get("Content-Type"), body, time.Now().Unix(), rand.Text(), ""))
	}}}, nil
}

type listItem struct {
	ID               string `json:"id"`
	NotAfter         string `json:"notAfter"`
	RevocationStatus string `json:"revocationStatus"`
	PEM              string `json:"pem"`
}

type detail struct {
	PEM            string `json:"pem"`
	RevocationDate string `json:"revocationDate"`
}

func (c *Client) Certificates(ctx context.Context, known map[string]integrations.Known, save func(integrations.Certificate) error) (int, error) {
	skipped := 0
	seen := map[string]bool{}
	for offset := 0; ; {
		var page struct {
			Items []listItem `json:"items"`
		}
		if err := c.call(ctx, "POST", "/certificates/", map[string]any{"limit": pageSize, "offset": offset, "pem": true}, &page); err != nil {
			return skipped, err
		}
		// The server may use smaller pages than asked for, so only an empty
		// page is the end.
		if len(page.Items) == 0 {
			return skipped, nil
		}
		offset += len(page.Items)
		fresh := false
		for _, item := range page.Items {
			if item.ID == "" || seen[item.ID] {
				continue
			}
			seen[item.ID], fresh = true, true
			ok, err := c.certificate(ctx, item, known, save)
			if err != nil {
				return skipped, err
			}
			if !ok {
				skipped++
			}
		}
		if !fresh {
			return skipped, errors.New("HydrantID returned the same page of certificates twice")
		}
	}
}

// certificate saves one listed certificate. It returns false if it is unreadable.
func (c *Client) certificate(ctx context.Context, item listItem, known map[string]integrations.Known, save func(integrations.Certificate) error) (bool, error) {
	switch item.RevocationStatus {
	case "PENDING", "IN_PROCESS", "FAILED": // nothing was issued
		return true, nil
	}
	if end := parseTime(item.NotAfter); end != nil && time.Since(*end) > keepExpired {
		return true, nil
	}
	revoked := item.RevocationStatus == "REVOKED"
	before, have := known[item.ID]
	if have && (!revoked || before.Revoked) {
		return true, save(integrations.Certificate{ExternalID: item.ID})
	}

	out := integrations.Certificate{ExternalID: item.ID}
	text := item.PEM
	if text == "" || revoked { // only the detail has the revocation date
		var d detail
		err := c.call(ctx, "GET", "/certificates/"+url.PathEscape(item.ID), nil, &d)
		if errors.Is(err, rest.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		text = d.PEM
		if revoked {
			if out.RevokedAt = parseTime(d.RevocationDate); out.RevokedAt == nil {
				now := time.Now()
				out.RevokedAt = &now
			}
		}
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return false, nil
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, nil
	}
	out.X509 = parsed
	return true, save(out)
}

var methods = map[string]string{
	"DNS":              "DNS record",
	"WELLKNOWN":        "File on the website",
	"IMPORT":           "Imported",
	"PERSISTENTDNSTXT": "Persistent DNS record",
}

func (c *Client) Domains(ctx context.Context) ([]integrations.Domain, error) {
	var list []struct {
		ID     string `json:"id"`
		Domain string `json:"domain"`
		Status string `json:"status"`
		Until  string `json:"domainValidUntil"`
		Method string `json:"method"`
	}
	if err := c.call(ctx, "GET", "/domains/", nil, &list); err != nil {
		return nil, err
	}
	out := []integrations.Domain{}
	for _, d := range list {
		if d.ID == "" || d.Domain == "" {
			continue
		}
		method, ok := methods[d.Method]
		if !ok {
			method = d.Method
		}
		until := parseTime(d.Until)
		if d.Status == "EXPIRED" && (until == nil || until.After(time.Now())) {
			now := time.Now()
			until = &now
		}
		out = append(out, integrations.Domain{
			ExternalID: d.ID, Name: strings.ToLower(d.Domain), Validated: d.Status == "VALIDATED", ValidUntil: until, Method: method,
		})
	}
	return out, nil
}

func parseTime(s string) *time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	return c.rest.Call(ctx, method, path, "application/json", in, out)
}
