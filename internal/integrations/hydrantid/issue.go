package hydrantid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// issuer is a Client that may also request certificates.
type issuer struct{ *Client }

var _ integrations.Issuer = issuer{}

type component struct {
	Tag          string   `json:"tag"`
	Label        string   `json:"label"`
	Required     bool     `json:"required"`
	DefaultValue string   `json:"defaultValue"`
	CopyToSAN    bool     `json:"copyAsFirstSAN"`
	Values       []string `json:"values"`
}

type period struct {
	Years  float64 `json:"years,omitempty"`
	Months float64 `json:"months,omitempty"`
	Days   float64 `json:"days,omitempty"`
}

type policy struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Details struct {
		Validity struct {
			Required bool   `json:"required"`
			Default  period `json:"defaultValue"`
			Max      period `json:"maxValue"`
		} `json:"validity"`
		Subject      []component `json:"dnComponents"`
		Names        []component `json:"subjectAltNames"`
		ExpiryEmails *component  `json:"expiryEmails"`
		Custom       []component `json:"customFields"`
	} `json:"details"`
	Enabled struct {
		REST bool `json:"rest"`
	} `json:"enabled"`
}

// forServers leaves out policies for people's email and login certificates.
func (p policy) forServers() bool {
	return p.Enabled.REST && p.Type != "IMPORTED" &&
		(slices.ContainsFunc(p.Details.Names, func(c component) bool { return c.Tag == "DNSNAME" }) ||
			slices.ContainsFunc(p.Details.Subject, func(c component) bool { return c.CopyToSAN }))
}

const (
	subjectField = "subject."
	customField  = "custom."
	emailField   = "expiryEmails"
)

// fields are what a person must fill in, because the policy has no default.
func (p policy) fields() []integrations.ProfileField {
	out := []integrations.ProfileField{}
	ask := func(name string, c component) {
		if c.Required && c.DefaultValue == "" {
			label := c.Label
			if label == "" {
				label = c.Tag
			}
			out = append(out, integrations.ProfileField{Name: name, Label: label, Options: c.Values, Required: true})
		}
	}
	for _, c := range p.Details.Subject {
		if c.Tag != "CN" {
			ask(subjectField+c.Tag, c)
		}
	}
	for _, c := range p.Details.Custom {
		ask(customField+c.Tag, c)
	}
	if c := p.Details.ExpiryEmails; c != nil {
		ask(emailField, *c)
	}
	return out
}

func (c issuer) Profiles(ctx context.Context) ([]integrations.Profile, error) {
	var policies []policy
	if err := c.call(ctx, "GET", "/policies/?imported=false", nil, &policies); err != nil {
		return nil, err
	}
	out := []integrations.Profile{}
	for _, p := range policies {
		if p.forServers() {
			out = append(out, integrations.Profile{ID: p.ID, Name: p.Name, Fields: p.fields()})
		}
	}
	return out, nil
}

type status struct {
	ID            string          `json:"id"`
	Status        string          `json:"issuanceStatus"`
	Details       json.RawMessage `json:"issuanceStatusDetails"`
	CertificateID string          `json:"certificateId"`
}

func (c issuer) Request(ctx context.Context, o integrations.Order) (integrations.Progress, error) {
	path, body := "/csr/", map[string]any{}
	if o.Replaces != "" {
		path, body = "/certificates/"+url.PathEscape(o.Replaces)+"/renew", map[string]any{"reuseCsr": false, "csr": o.CSR}
	} else {
		var p policy
		if err := c.call(ctx, "GET", "/policies/"+url.PathEscape(o.Profile), nil, &p); err != nil {
			return integrations.Progress{}, err
		}
		body = p.order(o)
	}
	var s status
	if err := c.rest.Change(ctx, "POST", path, body, &s); err != nil {
		return integrations.Progress{}, err
	}
	if s.ID == "" {
		return integrations.Progress{}, &integrations.Unsure{Err: errors.New("HydrantID did not say how to find the request again")}
	}
	// The certificate is collected separately, so that failing to read it
	// does not look like a failed request.
	return integrations.Progress{ExternalID: s.ID, State: integrations.ProgressWaiting, Detail: s.waitsFor()}, nil
}

func (p policy) order(o integrations.Order) map[string]any {
	subject := map[string]any{}
	custom := map[string]string{}
	value := func(name string, c component) string {
		if v := o.Fields[name]; v != "" {
			return v
		}
		return c.DefaultValue
	}
	for _, c := range p.Details.Subject {
		v := value(subjectField+c.Tag, c)
		switch {
		case c.Tag == "CN" || v == "":
		case c.Tag == "OU" || c.Tag == "DC":
			subject[c.Tag] = []string{v}
		default:
			subject[c.Tag] = v
		}
	}
	names := map[string][]string{}
	for _, n := range o.Names {
		tag := "DNSNAME"
		if net.ParseIP(n) != nil {
			tag = "IPADDRESS"
		}
		names[tag] = append(names[tag], n)
	}
	// A common name can only have 64 characters.
	if i := slices.IndexFunc(o.Names, func(n string) bool { return len(n) <= 64 }); i >= 0 {
		subject["CN"] = o.Names[i]
	}
	body := map[string]any{
		"policy": p.ID, "csr": o.CSR, "dnComponents": subject, "subjectAltNames": names, "comment": o.Reference,
	}
	for _, c := range p.Details.Custom {
		if v := value(customField+c.Tag, c); v != "" {
			custom[c.Tag] = v
		}
	}
	if len(custom) > 0 {
		body["customFields"] = custom
	}
	if c := p.Details.ExpiryEmails; c != nil {
		if v := value(emailField, *c); v != "" {
			body["expiryEmails"] = strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(",; ", r) })
		}
	}
	if v := p.Details.Validity; v.Default != (period{}) {
		body["validity"] = v.Default
	} else if v.Required && v.Max != (period{}) {
		body["validity"] = v.Max
	}
	return body
}

func (s status) waitsFor() string {
	if s.Status == "APPROVAL_REQUIRED" {
		return "Someone has to approve it in HydrantID."
	}
	return ""
}

func (s status) reason() string {
	var details struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	json.Unmarshal(s.Details, &details)
	for _, text := range []string{details.Message, details.Error} {
		if text != "" {
			return text
		}
	}
	if text := strings.TrimSpace(string(s.Details)); text != "" && text != "null" && text != "{}" && len(text) < 500 {
		return text
	}
	return "it gave no reason"
}

func (c issuer) Progress(ctx context.Context, id string) (integrations.Progress, error) {
	out := integrations.Progress{ExternalID: id, State: integrations.ProgressWaiting}
	var s status
	if err := c.call(ctx, "GET", "/csr/"+url.PathEscape(id)+"/status", nil, &s); err != nil {
		return out, err
	}
	switch s.Status {
	case "ISSUED":
	case "FAILED":
		out.State, out.Detail = integrations.ProgressFailed, "HydrantID could not issue it: "+s.reason()
		return out, nil
	case "REJECTED", "CANCELLED":
		out.State, out.Detail = integrations.ProgressFailed, "The request was "+strings.ToLower(s.Status)+" in HydrantID"
		return out, nil
	default:
		out.Detail = s.waitsFor()
		return out, nil
	}
	if s.CertificateID == "" {
		return out, nil // not ready to collect yet
	}
	// Only this has the intermediate certificates too.
	var text []byte
	if err := c.rest.Call(ctx, "GET", "/certificates/"+url.PathEscape(s.CertificateID)+"/pem?chain=true", "application/x-pem-file", nil, &text); err != nil {
		return out, fmt.Errorf("the certificate was issued but could not be collected: %w", err)
	}
	out.State, out.CertificateID, out.PEM = integrations.ProgressIssued, s.CertificateID, string(text)
	return out, nil
}

// UnmarshalJSON accepts numbers sent as text, which the API does in places.
func (p *period) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	number := func(name string) float64 {
		n, _ := strconv.ParseFloat(fmt.Sprint(raw[name]), 64)
		return n
	}
	*p = period{number("years"), number("months"), number("days")}
	return nil
}
