// Package akamai reads certificates, where they are deployed and how their
// renewals are going from Akamai's Certificate Provisioning System (CPS). If an
// admin allows it, it also installs new ones.
// API reference: https://techdocs.akamai.com/cps/reference/api
package akamai

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const (
	apiVersion = "v2"
	base       = "/cps/" + apiVersion
	// enrollmentFormat is the version of what CPS says about an enrollment. The
	// API gives each of its formats one, and this is the one that grows.
	enrollmentFormat = "v11"
)

var Kind = integrations.Kind{
	ID:          "akamai",
	Name:        "Akamai",
	Category:    integrations.CategoryEdge,
	APIs:        []integrations.API{{Name: "CPS", Version: apiVersion}, {Name: "CPS enrollment format", Version: enrollmentFormat}},
	Description: "Reads certificates on the production network and shows renewals that are stuck. Can also install renewed certificates from another CA.",
	Permissions: []integrations.Permission{
		{Name: "CPS: READ-ONLY", Why: "Reads certificates and the state of their renewals."},
		{Name: "CPS: READ-WRITE", Why: "Installs renewed certificates. Use it instead of READ-ONLY.", When: "you turn on installing"},
	},
	Fields: []integrations.Field{
		{Name: "host", Label: "Host", Help: "The host line of the API client's .edgerc file. The client needs access to CPS. Read-only is enough unless it installs certificates."},
		{Name: "contracts", Label: "Contract IDs", Help: "Separate several with commas."},
		{Name: "clientToken", Label: "Client token", Secret: true},
		{Name: "accessToken", Label: "Access token", Secret: true},
		{Name: "clientSecret", Label: "Client secret", Secret: true},
		integrations.InstallingField,
	},
	Connect: func(s map[string]string) (any, error) {
		host := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(s["host"]), "https://"), "/")
		// Requests go only to Akamai, whatever an admin types.
		if !validHost.MatchString(host) {
			return nil, errors.New("the host must look like akab-example.luna.akamaiapis.net")
		}
		contracts := strings.FieldsFunc(s["contracts"], func(r rune) bool { return r == ',' || r == ' ' })
		c, err := New("https://"+host, contracts, s["clientToken"], s["accessToken"], s["clientSecret"])
		if err != nil || s[integrations.InstallingSetting] != integrations.InstallingOn {
			return c, err
		}
		return installer{c}, nil
	},
}

var (
	validHost     = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*\.akamaiapis\.net$`)
	validContract = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	validID       = regexp.MustCompile(`^[0-9]+$`)
)

type Client struct {
	contracts []string
	rest      *rest.Client
}

var _ integrations.DeploymentLister = (*Client)(nil)

func New(base string, contracts []string, clientToken, accessToken, clientSecret string) (*Client, error) {
	c := &Client{}
	for _, id := range contracts {
		id = strings.TrimPrefix(id, "ctr_") // how other Akamai APIs write it
		if !validContract.MatchString(id) {
			return nil, fmt.Errorf("%q is not a contract ID", id)
		}
		if !slices.Contains(c.contracts, id) {
			c.contracts = append(c.contracts, id)
		}
	}
	if len(c.contracts) == 0 {
		return nil, errors.New("at least one contract ID is needed")
	}
	if strings.ContainsAny(clientToken+accessToken, ";\r\n") {
		return nil, errors.New("a token contains characters that are not allowed")
	}
	auth := credentials{clientToken, accessToken, clientSecret}
	c.rest = &rest.Client{
		System: "Akamai", Base: base,
		Sign: func(r *http.Request, body []byte) {
			r.Header.Set("Authorization", auth.authorization(r, body, time.Now().UTC().Format("20060102T15:04:05-0700"), rand.Text()))
		},
		// CPS allows an account 35 requests a minute, shared with
		// everything else that uses it. This leaves some for others.
		Every: 2500 * time.Millisecond,
		Busy:  30 * time.Second,
	}
	return c, nil
}

// id is a number in some answers and a string in others.
type id string

func (i *id) UnmarshalJSON(b []byte) error {
	*i = id(strings.Trim(string(b), `"`))
	if !validID.MatchString(string(*i)) {
		return fmt.Errorf("%s is not an ID", b)
	}
	return nil
}

type enrollment struct {
	ID        id         `json:"id"`
	RenewsAt  *time.Time `json:"autoRenewalStartTime"`
	Authority string     `json:"ra"`
	CSR       struct {
		CN   string   `json:"cn"`
		SANs []string `json:"sans"`
	} `json:"csr"`
	Network struct {
		Secure string `json:"secureNetwork"`
	} `json:"networkConfiguration"`
	ChangeManagement bool `json:"changeManagement"`
	// The last one is the most recent.
	PendingChanges []struct {
		Location string `json:"location"`
	} `json:"pendingChanges"`
}

type active struct {
	ID         id `json:"id"`
	Production *struct {
		Primary *fingerprint  `json:"primaryCertificate"`
		Stacked []fingerprint `json:"multiStackedCertificates"`
	} `json:"production"`
}

type fingerprint struct {
	SHA256 string `json:"sha256Fingerprint"`
}

func (c *Client) get(ctx context.Context, path, version string, out any) error {
	return c.rest.Call(ctx, "GET", base+path, "application/vnd.akamai.cps."+version+"+json", nil, out)
}

func (c *Client) Deployments(ctx context.Context, known func(string) (bool, error), save func(integrations.Deployment) error) (skipped int, err error) {
	for _, contract := range c.contracts {
		n, err := c.contract(ctx, contract, known, save)
		skipped += n
		if err != nil {
			return skipped, fmt.Errorf("contract %s: %w", contract, err)
		}
	}
	return skipped, nil
}

func (c *Client) contract(ctx context.Context, contract string, known func(string) (bool, error), save func(integrations.Deployment) error) (skipped int, err error) {
	query := "?contractId=" + url.QueryEscape(contract)
	var enrollments struct {
		Items []enrollment `json:"enrollments"`
	}
	if err := c.get(ctx, "/enrollments"+query, "enrollments."+enrollmentFormat, &enrollments); err != nil {
		return 0, err
	}
	var actives struct {
		Items []active `json:"enrollments"`
	}
	if err := c.get(ctx, "/active-certificates"+query, "active-certificates.v2", &actives); err != nil {
		return 0, err
	}
	serving := map[id][]string{}
	for _, a := range actives.Items {
		if a.Production == nil {
			continue
		}
		all := a.Production.Stacked
		if a.Production.Primary != nil {
			all = append(all, *a.Production.Primary)
		}
		for _, f := range all {
			serving[a.ID] = append(serving[a.ID], strings.ToLower(strings.ReplaceAll(f.SHA256, ":", "")))
		}
	}

	for _, e := range enrollments.Items {
		d := integrations.Deployment{ExternalID: string(e.ID), Name: strings.ToLower(e.CSR.CN), Names: e.CSR.SANs, Place: "Production network, enrollment " + string(e.ID)}
		if e.Network.Secure == "enhanced-tls" {
			d.Place = "Enhanced TLS production network, enrollment " + string(e.ID)
		}
		// With two kinds of key there are two certificates to renew at once,
		// which needs a person for now.
		d.Installable = e.Authority == thirdParty && len(serving[e.ID]) == 1
		if d.Renewal, err = c.renewal(ctx, e); err != nil {
			return skipped, err
		}
		unknown := false
		for _, sha := range serving[e.ID] {
			found, err := known(sha)
			if err != nil {
				return skipped, err
			}
			if found {
				d.Known = append(d.Known, sha)
			}
			unknown = unknown || !found
		}
		if unknown {
			n := 0
			if d.Certificates, n, err = c.download(ctx, e.ID); err != nil {
				return skipped, err
			}
			skipped += n
			d.Known = nil // the download has them all, and is newer
		}
		if err := save(d); err != nil {
			return skipped, err
		}
	}
	return skipped, nil
}

func (c *Client) download(ctx context.Context, enrollment id) (out []*x509.Certificate, skipped int, err error) {
	type item struct {
		PEM string `json:"certificate"`
	}
	var deployed struct {
		Primary *item  `json:"primaryCertificate"`
		Stacked []item `json:"multiStackedCertificates"`
	}
	err = c.get(ctx, "/enrollments/"+string(enrollment)+"/deployments/production", "deployment.v8", &deployed)
	if errors.Is(err, rest.ErrNotFound) {
		return nil, 0, nil // removed a moment ago
	}
	if err != nil {
		return nil, 0, err
	}
	all := deployed.Stacked
	if deployed.Primary != nil {
		all = append(all, *deployed.Primary)
	}
	for _, i := range all {
		block, _ := pem.Decode([]byte(i.PEM))
		if block == nil {
			skipped++
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			skipped++
			continue
		}
		out = append(out, parsed)
	}
	return out, skipped, nil
}

// thirdParty is the authority of an enrollment for certificates from any CA.
const thirdParty = "third-party"

// lateAfter is how overdue a renewal must be before it counts as failed.
const lateAfter = 24 * time.Hour

type change struct {
	Inputs []struct {
		Required bool   `json:"requiredToProceed"`
		Update   string `json:"update"`
	} `json:"allowedInput"`
	Info struct {
		State       string `json:"state"`
		Description string `json:"description"`
		Error       *struct {
			Description string `json:"description"`
		} `json:"error"`
	} `json:"statusInfo"`
}

// latest looks up the most recent of the pending changes. There must be one.
func (c *Client) latest(ctx context.Context, e enrollment) (id string, out change, err error) {
	id = path.Base(e.PendingChanges[len(e.PendingChanges)-1].Location)
	if !validID.MatchString(id) {
		return id, out, fmt.Errorf("enrollment %s has a pending change without an ID", e.ID)
	}
	return id, out, c.get(ctx, "/enrollments/"+string(e.ID)+"/changes/"+id, "change.v2", &out)
}

func (c *Client) renewal(ctx context.Context, e enrollment) (integrations.Renewal, error) {
	// Akamai cannot get a third-party certificate by itself: a person has to
	// upload each new one.
	r := integrations.Renewal{Automatic: e.Authority != thirdParty, State: integrations.RenewalIdle, StartsAt: e.RenewsAt}
	if len(e.PendingChanges) == 0 {
		if e.RenewsAt != nil && time.Since(*e.RenewsAt) > lateAfter {
			r.State, r.Detail = integrations.RenewalFailed, "The renewal is overdue and Akamai has not started it."
		}
		return r, nil
	}
	_, status, err := c.latest(ctx, e)
	if errors.Is(err, rest.ErrNotFound) {
		return r, nil // finished a moment ago
	}
	if err != nil {
		return r, err
	}
	switch status.Info.State {
	case "completed":
		return r, nil
	case "awaiting-input":
		r.State = integrations.RenewalNeedsAction
	case "error", "suspended", "cancelled":
		r.State = integrations.RenewalFailed
	default:
		r.State = integrations.RenewalRunning
	}
	r.Detail = strings.TrimSpace(status.Info.Description)
	if status.Info.Error != nil {
		r.State = integrations.RenewalFailed
		r.Detail = strings.TrimSpace(r.Detail + " " + status.Info.Error.Description)
	}
	return r, nil
}
