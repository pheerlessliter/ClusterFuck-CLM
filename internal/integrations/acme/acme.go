// Package acme gets certificates from Let's Encrypt, or from any other CA that
// speaks ACME (RFC 8555). It proves that names are yours with DNS records only,
// because that works for every name, including wildcards, wherever it is served.
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

const (
	staging    = "Let's Encrypt staging, for trying it out"
	production = "Let's Encrypt"
	custom     = "Another CA, at the address below"

	agreed = "I agree to them"

	stagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

	// anyProfile is for a CA that has no profiles to choose from.
	anyProfile = "default"
)

// Kind is the integration. control can refuse addresses, as in net.Dialer. Roots
// may be nil, and are for a CA inside your network.
func Kind(control func(network, address string, c syscall.RawConn) error, roots *x509.CertPool) integrations.Kind {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: control}).DialContext
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	return integrations.Kind{
		ID:       "acme",
		Name:     "Let's Encrypt and other ACME CAs",
		Category: integrations.CategoryCA,
		// The only one that the acme package speaks, whichever CA it is.
		APIs:        []integrations.API{{Name: "ACME", Version: "v2 (RFC 8555)"}},
		Description: "Requests and renews certificates. It proves that a domain is yours with a DNS record, which it can write itself in Route 53, NS1 and Cloudflare zones that are connected here.",
		Fields: []integrations.Field{
			{Name: "ca", Label: "CA", Options: []string{staging, production, custom}, Help: "Browsers do not trust the certificates from staging."},
			{Name: "directory", Label: "Directory address", Optional: true, Help: "Only for another CA, such as https://ca.example.com/acme/directory."},
			{Name: "terms", Label: "Terms of service of the CA", Options: []string{"I have not agreed to them", agreed}, Help: "Read them on the CA's website. For Let's Encrypt, that is letsencrypt.org/repository. No certificate can be requested before you agree."},
			{Name: "eab_id", Label: "External account key ID", Optional: true, Help: "Only if the CA gave you one. Let's Encrypt does not."},
			{Name: "eab_key", Label: "External account key", Optional: true, Secret: true},
			integrations.IssuingField,
			{Name: "account_key", Label: "Account key", Secret: true, Make: newKey},
		},
		CA: func(s map[string]string) string {
			switch s["ca"] {
			case production:
				return "Let's Encrypt"
			case custom:
				// Such as acme.zerossl.com or dv.acme-v02.api.pki.goog.
				return strings.ReplaceAll(s["directory"], "pki.goog", "googletrustservices")
			}
			return ""
		},
		Connect: func(s map[string]string) (any, error) { return connect(s, client) },
	}
}

func newKey() (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	return base64.StdEncoding.EncodeToString(der), err
}

type client struct {
	acme *acme.Client
	eab  *acme.ExternalAccountBinding
}

// issuer is a client that may request certificates.
type issuer struct{ client }

var (
	_ integrations.Checker   = client{}
	_ integrations.Validator = issuer{}
)

func connect(s map[string]string, h *http.Client) (any, error) {
	c := client{acme: &acme.Client{
		HTTPClient: h, UserAgent: "clusterfuck-clm",
		// The worker asks again later anyway, so only a used nonce is worth it.
		RetryBackoff: func(n int, _ *http.Request, res *http.Response) time.Duration {
			if n > 3 || res.StatusCode != http.StatusBadRequest {
				return -1
			}
			return 100 * time.Millisecond
		},
	}}
	switch s["ca"] {
	case production:
		c.acme.DirectoryURL = acme.LetsEncryptURL
	case staging:
		c.acme.DirectoryURL = stagingURL
	default:
		u, err := url.Parse(s["directory"])
		if err != nil || u.Host == "" || u.Scheme != "https" {
			return nil, errors.New("enter the directory address of the CA, which starts with https://")
		}
		c.acme.DirectoryURL = u.String()
	}
	if s["ca"] != custom && s["directory"] != "" {
		return nil, fmt.Errorf("leave the directory address blank, or choose %q", custom)
	}
	if id := s["eab_id"]; id != "" {
		// CAs show it as base64url, with or without padding.
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s["eab_key"], "="))
		if err != nil || len(key) == 0 {
			return nil, errors.New("the external account key is not in the form that CAs hand out")
		}
		c.eab = &acme.ExternalAccountBinding{KID: id, Key: key}
	}
	der, err := base64.StdEncoding.DecodeString(s["account_key"])
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("the account key: %w", err)
	}
	c.acme.Key = key.(crypto.Signer)
	if s[integrations.IssuingSetting] != integrations.IssuingOn {
		return c, nil
	}
	if s["terms"] != agreed {
		return nil, errors.New("agree to the CA's terms of service before you turn on requests")
	}
	return issuer{c}, nil
}

// Check only looks whether the CA is there. It makes no account.
func (c client) Check(ctx context.Context) error {
	_, err := c.acme.Discover(ctx)
	return explain(err)
}

// Check also shows whether the CA accepts the account.
func (c issuer) Check(ctx context.Context) error { return explain(c.account(ctx)) }

// account makes sure that there is one for the key.
func (c issuer) account(ctx context.Context) error {
	known, err := c.acme.GetReg(ctx, "")
	if err == nil {
		c.acme.KID = acme.KeyID(known.URI) // saves looking it up again
	}
	if !errors.Is(err, acme.ErrNoAccount) {
		return err
	}
	_, err = c.acme.Register(ctx, &acme.Account{ExternalAccountBinding: c.eab}, acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil
	}
	return err
}

func (c issuer) Profiles(ctx context.Context) ([]integrations.Profile, error) {
	dir, err := c.acme.Discover(ctx)
	if err != nil {
		return nil, explain(err)
	}
	if len(dir.Profiles) == 0 {
		return []integrations.Profile{{ID: anyProfile, Name: "Standard"}}, nil
	}
	var out []integrations.Profile
	for _, id := range slices.Sorted(maps.Keys(dir.Profiles)) {
		out = append(out, integrations.Profile{ID: string(id), Name: string(id)})
	}
	return out, nil
}

// Request makes an order. The CA issues nothing for it before Complete.
func (c issuer) Request(ctx context.Context, o integrations.Order) (integrations.Progress, error) {
	var out integrations.Progress
	// The order has to have the same names as the signing request, which a
	// platform may have written.
	csr, err := certs.ParseRequest([]byte(o.CSR))
	if err != nil {
		return out, err
	}
	for _, name := range csr.Names {
		if net.ParseIP(name) != nil {
			return out, fmt.Errorf("%s is an IP address, and a DNS record cannot prove that it is yours", name)
		}
	}
	if err := c.account(ctx); err != nil {
		return out, explain(err)
	}
	dir, err := c.acme.Discover(ctx)
	if err != nil {
		return out, explain(err)
	}
	var options []acme.OrderOption
	// A CA with profiles can have one that is really called that.
	if o.Profile != "" && (o.Profile != anyProfile || len(dir.Profiles) > 0) {
		options = append(options, acme.WithOrderIssuanceProfile(acme.ProfileName(o.Profile)))
	}
	order, err := c.acme.AuthorizeOrder(ctx, acme.DomainIDs(csr.Names...), options...)
	if err != nil {
		return out, explain(err)
	}
	return integrations.Progress{ExternalID: order.URI, State: integrations.ProgressWaiting}, nil
}

func (c issuer) Progress(ctx context.Context, id string) (integrations.Progress, error) {
	out := integrations.Progress{ExternalID: id, State: integrations.ProgressWaiting}
	order, err := c.acme.GetOrder(ctx, id)
	if err != nil {
		if gone(err) {
			return failed(id, "The CA does not know this order any more. Orders end after a few days"), nil
		}
		return out, explain(err)
	}
	switch order.Status {
	case acme.StatusReady:
		out.State = integrations.ProgressProven
	case acme.StatusProcessing:
		out.Detail = "The CA is making the certificate."
	case acme.StatusValid:
		chain, err := c.acme.FetchCert(ctx, order.CertURL, true)
		if err != nil {
			return out, explain(err)
		}
		return issued(id, order.CertURL, chain), nil
	case acme.StatusInvalid:
		return failed(id, c.reason(ctx, order)), nil
	default:
		out.Detail = "The CA is checking the DNS records."
		err = c.pending(ctx, order, func(a *acme.Authorization, ch *acme.Challenge) error {
			value, err := c.acme.DNS01ChallengeRecord(ch.Token)
			out.Records = append(out.Records, integrations.Record{Name: "_acme-challenge." + a.Identifier.Value, Value: value})
			return err
		})
		if errors.Is(err, errNoDNS) {
			return failed(id, err.Error()), nil
		}
		return out, explain(err)
	}
	return out, nil
}

var errNoDNS = errors.New("The CA does not accept DNS records as proof for these names")

// pending calls do for each name that the CA waits for us to prove.
func (c issuer) pending(ctx context.Context, order *acme.Order, do func(*acme.Authorization, *acme.Challenge) error) error {
	for _, u := range order.AuthzURLs {
		a, err := c.acme.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if a.Status != acme.StatusPending {
			continue
		}
		i := slices.IndexFunc(a.Challenges, func(ch *acme.Challenge) bool { return ch.Type == "dns-01" })
		if i < 0 {
			return errNoDNS
		}
		if a.Challenges[i].Status != acme.StatusPending {
			continue // it is being checked
		}
		if err := do(a, a.Challenges[i]); err != nil {
			return err
		}
	}
	return nil
}

func (c issuer) Confirm(ctx context.Context, id string) error {
	order, err := c.acme.GetOrder(ctx, id)
	if err != nil {
		return explain(err)
	}
	return explain(c.pending(ctx, order, func(_ *acme.Authorization, ch *acme.Challenge) error {
		_, err := c.acme.Accept(ctx, ch)
		return err
	}))
}

func (c issuer) Complete(ctx context.Context, id, csr string) (integrations.Progress, error) {
	waiting := integrations.Progress{ExternalID: id, State: integrations.ProgressWaiting, Detail: "The CA is making the certificate."}
	block, _ := pem.Decode([]byte(csr))
	if block == nil {
		return waiting, errors.New("the signing request could not be read")
	}
	order, err := c.acme.GetOrder(ctx, id)
	if err != nil || order.Status != acme.StatusReady {
		return waiting, explain(err)
	}
	// Most CAs only need a few seconds. For the others, Progress finds it later.
	short, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	chain, at, err := c.acme.CreateCertFromOrder(short, order, block.Bytes, true)
	var problem *acme.Error
	var invalid *acme.OrderError
	switch {
	case err == nil:
		return issued(id, at, chain), nil
	case errors.As(err, &invalid):
		return failed(id, explain(err).Error()), nil
	case errors.As(err, &problem) && problem.StatusCode/100 == 4 && problem.StatusCode != http.StatusTooManyRequests:
		return failed(id, explain(err).Error()), nil // asking again would not change it
	case short.Err() != nil && ctx.Err() == nil:
		return waiting, nil
	}
	return waiting, explain(err)
}

func failed(id, why string) integrations.Progress {
	return integrations.Progress{ExternalID: id, State: integrations.ProgressFailed, Detail: why}
}

func issued(id, certificate string, chain [][]byte) integrations.Progress {
	out := integrations.Progress{ExternalID: id, State: integrations.ProgressIssued, CertificateID: certificate}
	for _, der := range chain {
		out.PEM += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return out
}

// reason says why an order failed. The CA explains that at the name it could
// not check.
func (c issuer) reason(ctx context.Context, order *acme.Order) string {
	var why []string
	for _, u := range order.AuthzURLs {
		a, err := c.acme.GetAuthorization(ctx, u)
		if err != nil {
			continue
		}
		for _, ch := range a.Challenges {
			if ch.Status == acme.StatusInvalid && ch.Error != nil {
				why = append(why, a.Identifier.Value+": "+explain(ch.Error).Error())
			}
		}
	}
	switch {
	case len(why) > 0:
		return "The CA could not confirm that the domain is yours. " + strings.Join(why, ". ")
	case order.Error != nil:
		return explain(order.Error).Error()
	}
	return "The CA gave up on the order, and did not say why"
}

func gone(err error) bool {
	var problem *acme.Error
	return errors.As(err, &problem) && (problem.StatusCode == http.StatusNotFound || problem.StatusCode == http.StatusGone)
}

// explain turns the CA's own problem reports into sentences.
func explain(err error) error {
	var problem *acme.Error
	var invalid *acme.OrderError
	switch {
	case errors.As(err, &invalid) && invalid.Problem != nil:
		problem = invalid.Problem
	case !errors.As(err, &problem):
		return err
	}
	parts := []string{problem.Detail}
	for _, s := range problem.Subproblems {
		parts = append(parts, s.Detail)
	}
	text := strings.TrimSpace(strings.Join(parts, " "))
	if text == "" {
		text = fmt.Sprintf("status %d %s", problem.StatusCode, problem.ProblemType)
	}
	if len(text) > 800 {
		text = strings.ToValidUTF8(text[:800], "") + "…"
	}
	return fmt.Errorf("the CA answered: %s", text)
}
