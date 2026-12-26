// Package digicert reads certificates and domain validations from DigiCert
// CertCentral. It also requests certificates, if that is turned on.
// API reference: https://dev.digicert.com/certcentral-apis/services-api.html
package digicert

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const version = "v2"

var servers = map[string]string{
	"United States": "https://www.digicert.com/services/" + version,
	"Europe":        "https://certcentral.digicert.eu/services/" + version,
}

const skipApproval = "Skip it, because requests are approved here"

var Kind = integrations.Kind{
	ID:          "digicert",
	Name:        "DigiCert",
	Category:    integrations.CategoryCA,
	APIs:        []integrations.API{{Name: "CertCentral Services", Version: version}},
	CA:          func(map[string]string) string { return "DigiCert" },
	Description: "Reads issued certificates, revocations and domain validation dates from CertCentral. Can also request and renew certificates.",
	Permissions: []integrations.Permission{
		{Name: "API key restricted to View Only", Why: "Reads orders, certificates and domains."},
		{Name: "API key that may place orders", Why: "For new certificates and renewals. Use it instead of a View Only key.", When: "you turn on requests"},
	},
	Fields: []integrations.Field{
		{Name: "region", Label: "Account location", Options: []string{"United States", "Europe"}, Help: "Europe is for accounts at certcentral.digicert.eu."},
		{Name: "key", Label: "API key", Secret: true, Help: "A View Only key is enough, unless you want to request certificates."},
		integrations.IssuingField,
		{Name: "approval", Label: "Approval step in DigiCert", Options: []string{"Keep it", skipApproval}, Help: "If you keep it, someone has to approve every request in CertCentral too, even an automatic renewal. New orders can cost money."},
	},
	Connect: func(s map[string]string) (any, error) {
		c := New(servers[s["region"]], s["key"])
		if s[integrations.IssuingSetting] != integrations.IssuingOn {
			return c, nil
		}
		return issuer{c, s["approval"] == skipApproval}, nil
	},
}

const (
	pageSize = 1000
	// Certificates that ended longer ago than this are history, not inventory.
	keepExpired = 30 * 24 * time.Hour
)

type Client struct{ rest *rest.Client }

var (
	_ integrations.CertificateLister = (*Client)(nil)
	_ integrations.DomainLister      = (*Client)(nil)
)

func New(base, key string) *Client {
	return &Client{&rest.Client{
		System: "DigiCert", Base: base,
		Sign: func(r *http.Request, _ []byte) { r.Header.Set("X-DC-DEVKEY", key) },
		// It allows 1000 requests in 3 minutes, which other tools may share.
		Every: 250 * time.Millisecond, Busy: time.Minute,
	}}
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	return c.rest.Call(ctx, "GET", path, "application/json", nil, out)
}

// object is a JSON object that DigiCert writes as [] when it is empty.
type object[T any] struct{ V T }

func (o *object[T]) UnmarshalJSON(data []byte) error {
	if bytes.HasPrefix(data, []byte("[")) {
		return nil
	}
	return json.Unmarshal(data, &o.V)
}

type certificate struct {
	ID         int64    `json:"id"`
	Status     string   `json:"status"` // only in lists of duplicates and reissues
	CommonName string   `json:"common_name"`
	DNSNames   []string `json:"dns_names"`
	ValidTill  string   `json:"valid_till"`
	Platform   object[struct {
		ID int64 `json:"id"`
	}] `json:"server_platform"`
}

type product struct {
	NameID string `json:"name_id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
}

// forServers leaves out certificates for people, code and documents.
func (p product) forServers() bool {
	for _, other := range []string{"client", "code", "document", "email", "smime", "mark"} {
		if strings.Contains(p.Type, other) {
			return false
		}
	}
	return true
}

type listed struct {
	ID            int64               `json:"id"`
	Status        string              `json:"status"`
	Certificate   object[certificate] `json:"certificate"`
	Product       object[product]     `json:"product"`
	HasDuplicates bool                `json:"has_duplicates"`
	HasReissues   bool                `json:"has_reissues"`
}

// certificateID names a certificate along with its order, which is what a
// renewal needs.
func certificateID(order, certificate int64) string {
	return fmt.Sprintf("%d/%d", order, certificate)
}

func (c *Client) Certificates(ctx context.Context, known map[string]integrations.Known, save func(integrations.Certificate) error) (int, error) {
	skipped := 0
	seen := map[int64]bool{}
	for offset := 0; ; {
		var page struct {
			Orders []listed `json:"orders"`
		}
		if err := c.get(ctx, fmt.Sprintf("/order/certificate?sort=order_id&limit=%d&offset=%d", pageSize, offset), &page); err != nil {
			return skipped, err
		}
		if len(page.Orders) == 0 {
			return skipped, nil
		}
		offset += len(page.Orders)
		fresh := false
		for _, o := range page.Orders {
			if seen[o.ID] {
				continue
			}
			seen[o.ID], fresh = true, true
			n, err := c.order(ctx, o, known, save)
			skipped += n
			if err != nil {
				return skipped, err
			}
		}
		if !fresh {
			return skipped, errors.New("DigiCert returned the same page of orders twice")
		}
	}
}

// order saves every certificate of an order. It can have several: copies with
// other keys, and earlier ones that a reissue did not revoke.
func (c *Client) order(ctx context.Context, o listed, known map[string]integrations.Known, save func(integrations.Certificate) error) (skipped int, err error) {
	switch o.Status {
	case "issued", "expired", "revoked", "reissue_pending":
	default:
		return 0, nil // it has no certificate yet, or never got one
	}
	if !o.Product.V.forServers() {
		return 0, nil
	}
	all := []certificate{o.Certificate.V}
	// The current certificate is the newest, so an old order has nothing else either.
	if recent(o.Certificate.V) {
		for path, has := range map[string]bool{"duplicate": o.HasDuplicates, "reissue": o.HasReissues} {
			if !has {
				continue
			}
			var more struct {
				Certificates []certificate `json:"certificates"`
			}
			if err := c.get(ctx, fmt.Sprintf("/order/certificate/%d/%s", o.ID, path), &more); err != nil {
				return skipped, err
			}
			for _, d := range more.Certificates {
				if d.Status == "issued" || d.Status == "approved" {
					all = append(all, d)
				}
			}
		}
	}
	done := map[int64]bool{}
	for _, d := range all {
		if d.ID == 0 || done[d.ID] || !recent(d) {
			continue
		}
		done[d.ID] = true
		id := certificateID(o.ID, d.ID)
		revoked := o.Status == "revoked"
		before, have := known[id]
		if have && (!revoked || before.Revoked) {
			if err := save(integrations.Certificate{ExternalID: id}); err != nil {
				return skipped, err
			}
			continue
		}
		parsed, err := c.download(ctx, d.ID)
		if err != nil {
			return skipped, err
		}
		if parsed == nil {
			skipped++
			continue
		}
		out := integrations.Certificate{ExternalID: id, X509: parsed}
		if revoked { // DigiCert does not say when
			now := time.Now()
			out.RevokedAt = &now
		}
		if err := save(out); err != nil {
			return skipped, err
		}
	}
	return skipped, nil
}

func recent(d certificate) bool {
	end := parseTime(d.ValidTill)
	return end == nil || time.Since(*end) < keepExpired
}

func (c *Client) pem(ctx context.Context, id int64) (string, error) {
	var text []byte
	err := c.rest.Call(ctx, "GET", "/certificate/"+strconv.FormatInt(id, 10)+"/download/format/pem_noroot", "*/*", nil, &text)
	return string(text), err
}

// download returns nil if DigiCert has nothing readable for this certificate.
func (c *Client) download(ctx context.Context, id int64) (*x509.Certificate, error) {
	text, err := c.pem(ctx, id)
	switch rest.Status(err) {
	case http.StatusBadRequest, http.StatusNotFound:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for data := []byte(text); ; {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return nil, nil
		}
		// The intermediates come along, in an order that is not promised.
		if parsed, err := x509.ParseCertificate(block.Bytes); err == nil && !parsed.IsCA {
			return parsed, nil
		}
	}
}

var methods = map[string]string{
	"email":              "Email",
	"dns-txt-token":      "DNS record",
	"dns-cname-token":    "DNS record (CNAME)",
	"persistent-txt":     "Persistent DNS record",
	"http-token":         "File on the website",
	"http-token-static":  "File on the website",
	"http-token-dynamic": "File on the website",
}

func (c *Client) Domains(ctx context.Context) ([]integrations.Domain, error) {
	out := []integrations.Domain{}
	seen := map[int64]bool{}
	query := url.Values{"include_dcv_expiration_time": {"true"}, "filters[status]": {"active"}, "sort": {"id"}, "limit": {strconv.Itoa(pageSize)}}
	for offset := 0; ; {
		var page struct {
			Domains []struct {
				ID         int64  `json:"id"`
				Name       string `json:"name"`
				Method     string `json:"dcv_method"`
				Approved   string `json:"dcv_approval_method"` // the one that was used last
				Expiration object[struct {
					OV string `json:"ov"`
					EV string `json:"ev"`
				}] `json:"dcv_expiration"`
			} `json:"domains"`
		}
		query.Set("offset", strconv.Itoa(offset))
		if err := c.get(ctx, "/domain?"+query.Encode(), &page); err != nil {
			return nil, err
		}
		offset += len(page.Domains)
		fresh := false
		for _, d := range page.Domains {
			if d.ID == 0 || d.Name == "" || seen[d.ID] {
				continue
			}
			seen[d.ID], fresh = true, true
			until := parseTime(d.Expiration.V.OV)
			if until == nil {
				until = parseTime(d.Expiration.V.EV)
			}
			method := d.Approved
			if method == "" {
				method = d.Method
			}
			if name, ok := methods[method]; ok {
				method = name
			}
			out = append(out, integrations.Domain{
				ExternalID: strconv.FormatInt(d.ID, 10), Name: strings.ToLower(d.Name), Validated: until != nil, ValidUntil: until, Method: method,
			})
		}
		if !fresh {
			return out, nil
		}
	}
}

func parseTime(s string) *time.Time {
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}
