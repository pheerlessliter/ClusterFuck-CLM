// Package hydrantid reads certificates and domain validations from HydrantID
// Account Certificate Manager. It only reads.
// API reference: https://acm.hydrantid.com/api/v2/swagger/
package hydrantid

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

var servers = map[string]string{
	"production": "https://acm.hydrantid.com/api/v2",
	"staging":    "https://acm-stage.hydrantid.com/api/v2",
}

var Kind = integrations.Kind{
	ID:          "hydrantid",
	Name:        "HydrantID",
	Description: "Reads issued certificates, revocations and domain validation dates. It changes nothing in HydrantID.",
	Fields: []integrations.Field{
		{Name: "environment", Label: "Environment", Options: []string{"production", "staging"}},
		{Name: "keyId", Label: "API key ID", Help: "Create a key under your user in HydrantID. It sees what that user can see."},
		{Name: "key", Label: "API key secret", Secret: true},
	},
	Connect: func(s map[string]string) (any, error) {
		return New(servers[s["environment"]], s["keyId"], s["key"])
	},
}

const (
	pageSize = 200
	// Certificates that ended longer ago than this are history, not inventory.
	keepExpired = 30 * 24 * time.Hour
	maxResponse = 64 << 20
)

type Client struct {
	base    string
	id, key string
	http    *http.Client
	backoff time.Duration
}

var (
	_ integrations.CertificateLister = (*Client)(nil)
	_ integrations.DomainLister      = (*Client)(nil)
)

func New(base, id, key string) (*Client, error) {
	if strings.ContainsAny(id, "\"\\\r\n") {
		return nil, errors.New("the API key ID contains characters that are not allowed")
	}
	return &Client{base: base, id: id, key: key, backoff: 2 * time.Second, http: &http.Client{
		Timeout: 60 * time.Second,
		// A signature is only good for one address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

var errNotFound = errors.New("HydrantID does not have this")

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
		if errors.Is(err, errNotFound) {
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

// call retries when HydrantID is busy or unreachable. Every request it is used
// for only reads, so repeating one is harmless.
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	for attempt := 1; ; attempt++ {
		wait, err := c.once(ctx, method, path, in, out)
		if err == nil || wait < 0 || attempt == 4 {
			return err
		}
		wait = max(wait, c.backoff<<(attempt-1))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// once returns a negative wait if trying again would not help.
func (c *Client) once(ctx context.Context, method, path string, in, out any) (wait time.Duration, err error) {
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return -1, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return -1, err
	}
	const contentType = "application/json"
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", contentType)
	req.Header.Set("Authorization", hawkHeader(c.id, c.key, method, req.URL, contentType, body, time.Now().Unix(), rand.Text(), ""))

	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		return 0, fmt.Errorf("HydrantID could not be reached: %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return 0, fmt.Errorf("the answer from HydrantID was cut off: %w", err)
	}
	if len(data) > maxResponse {
		return -1, errors.New("the answer from HydrantID was too large")
	}
	switch {
	case res.StatusCode == http.StatusOK:
		if err := json.Unmarshal(data, out); err != nil {
			return -1, fmt.Errorf("the answer from HydrantID could not be read: %w", err)
		}
		return 0, nil
	case res.StatusCode == http.StatusNotFound:
		return -1, errNotFound
	case res.StatusCode == http.StatusUnauthorized:
		return -1, errors.New("HydrantID rejected the API key. Check the key, and that this server's clock is right")
	case res.StatusCode == http.StatusForbidden:
		return -1, errors.New("the HydrantID user behind this API key is not allowed to read this")
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		return time.Duration(min(max(seconds, 0), 60)) * time.Second, fmt.Errorf("HydrantID answered with status %d", res.StatusCode)
	}
	return -1, fmt.Errorf("HydrantID answered with status %d", res.StatusCode)
}
