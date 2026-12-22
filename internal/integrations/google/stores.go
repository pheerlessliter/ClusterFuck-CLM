package google

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// found is what a project holds, and what could not be read of it.
type found struct {
	deployments []integrations.Deployment
	skipped     int
	unread      []string // beginnings of external IDs
	why         []error
}

func (f *found) missing(prefix string, err error) {
	f.unread, f.why = append(f.unread, prefix), append(f.why, err)
}

// An sslCertificate is a certificate in Compute Engine.
type sslCertificate struct {
	Name        string     `json:"name"`
	SelfLink    string     `json:"selfLink"`
	Type        string     `json:"type"`
	Certificate string     `json:"certificate"`
	ExpireTime  *time.Time `json:"expireTime"`
	Names       []string   `json:"subjectAlternativeNames"`
	Managed     struct {
		Status       string            `json:"status"`
		Domains      []string          `json:"domains"`
		DomainStatus map[string]string `json:"domainStatus"`
	} `json:"managed"`
}

type proxy struct {
	Name           string   `json:"name"`
	SelfLink       string   `json:"selfLink"`
	URLMap         string   `json:"urlMap"`
	Service        string   `json:"service"`
	Certificates   []string `json:"sslCertificates"`
	CertificateMap string   `json:"certificateMap"`
}

// A balancer is a load balancer, seen from the proxy that holds its certificates.
type balancer struct {
	name         string
	addresses    []string
	certificates []string // as from place
}

func (b balancer) String() string {
	switch n := len(b.addresses); n {
	case 0:
		return "load balancer " + b.name + " (no address)"
	case 1:
		return "load balancer " + b.name + " (" + b.addresses[0] + ")"
	default:
		return fmt.Sprintf("load balancer %s (%s and %d more)", b.name, b.addresses[0], n-1)
	}
}

// managed is a certificate in Certificate Manager.
type managed struct {
	Name        string     `json:"name"`
	Scope       string     `json:"scope"`
	Certificate string     `json:"pemCertificate"`
	ExpireTime  *time.Time `json:"expireTime"`
	Names       []string   `json:"sanDnsnames"`
	UsedBy      []struct {
		Name string `json:"name"`
	} `json:"usedBy"`
	Managed *struct {
		State    string    `json:"state"`
		Domains  []string  `json:"domains"`
		Issuance string    `json:"issuanceConfig"`
		Issue    issue     `json:"provisioningIssue"`
		Attempts []attempt `json:"authorizationAttemptInfo"`
	} `json:"managed"`
	Identity *struct {
		State    string `json:"state"`
		Identity string `json:"identity"`
		Issue    issue  `json:"provisioningIssue"`
	} `json:"managedIdentity"`
}

type issue struct {
	Reason  string `json:"reason"`
	Details string `json:"details"`
}

type attempt struct {
	Domain          string `json:"domain"`
	State           string `json:"state"`
	FailureReason   string `json:"failureReason"`
	Details         string `json:"details"`
	Troubleshooting struct {
		Issues []string `json:"issues"`
		CNAME  struct {
			Name     string `json:"name"`
			Expected string `json:"expectedData"`
		} `json:"cname"`
	} `json:"troubleshooting"`
}

type certificateMap struct {
	Name    string `json:"name"`
	Targets []struct {
		HTTPS string `json:"targetHttpsProxy"`
		SSL   string `json:"targetSslProxy"`
	} `json:"gclbTargets"`
}

// place is the part of a resource name after its project, such as
// global/sslCertificates/shop. Google writes the same resource in several ways.
func place(resource string) string {
	_, rest, _ := strings.Cut(resource, "/projects/")
	if after, ok := strings.CutPrefix(resource, "projects/"); ok {
		rest = after
	}
	_, rest, _ = strings.Cut(rest, "/")
	rest = strings.TrimPrefix(rest, "locations/")
	return strings.TrimPrefix(rest, "regions/")
}

func last(resource string) string { return resource[strings.LastIndex(resource, "/")+1:] }

// region is the first part of a place.
func region(place string) string {
	r, _, _ := strings.Cut(place, "/")
	return r
}

func (s *session) read(ctx context.Context, p project) (f found) {
	inManager, inCompute := managerHost+"projects/"+p.ID+"/", computeHost+"projects/"+p.ID+"/"

	classic, err := aggregated[sslCertificate](ctx, s, p, "sslCertificates")
	classicFailed := err != nil && !p.without(err)
	if classicFailed {
		f.missing(inCompute, err)
	}

	var modern []managed
	var unreachable []string
	err = pages(ctx, s.manager, "/projects/"+url.PathEscape(p.ID)+"/locations/-/certificates", nil, func(page struct {
		Certificates []managed `json:"certificates"`
		Unreachable  []string  `json:"unreachable"`
	}) {
		modern = append(modern, page.Certificates...)
		unreachable = append(unreachable, page.Unreachable...)
	})
	if err != nil && !p.without(err) {
		f.missing(inManager, err)
		modern, unreachable = nil, nil
	}
	for _, l := range unreachable {
		f.missing(inManager+"locations/"+last(l)+"/", fmt.Errorf("Certificate Manager could not reach %s", last(l)))
	}
	if len(classic)+len(modern) == 0 {
		return f
	}

	balancers, err := s.balancers(ctx, p)
	if err != nil && !p.without(err) {
		if !classicFailed {
			f.missing(inCompute, err)
		}
		classic = nil // whether they are in use is not known
	}
	for _, c := range classic {
		f.add(s.fromCompute(p, c, balancers))
	}

	var targets map[string][]string
	if slices.ContainsFunc(modern, func(c managed) bool { return len(c.UsedBy) > 0 }) {
		if targets, err = s.certificateMaps(ctx, p); err != nil {
			f.missing(inManager, err)
			return f
		}
	}
	for _, c := range modern {
		f.add(s.fromManager(p, c, balancers, targets))
	}
	return f
}

func (f *found) add(h held) {
	// Leftovers that nothing uses: certificates that have ended, and requests
	// that never became one.
	if len(h.users) == 0 && (h.endsAt != nil && !h.endsAt.After(h.now) || h.endsAt == nil && h.gaveUp) {
		return
	}
	d, ok := h.deployment()
	if !ok {
		f.skipped++
	}
	f.deployments = append(f.deployments, d)
}

// aggregated lists something in all the regions of Compute Engine, and what is
// global. The whole list fails if a region does not answer.
func aggregated[T any](ctx context.Context, s *session, p project, what string) (out []T, err error) {
	err = pages(ctx, s.compute, "/projects/"+url.PathEscape(p.ID)+"/aggregated/"+what, nil, func(page struct {
		Items map[string]map[string]jsonList[T] `json:"items"`
	}) {
		for _, where := range slices.Sorted(maps.Keys(page.Items)) {
			out = append(out, page.Items[where][what]...)
		}
	})
	return out, err
}

// balancers returns every load balancer that can hold certificates, by the
// place of its proxy.
func (s *session) balancers(ctx context.Context, p project) (map[string]balancer, error) {
	proxies, err := aggregated[proxy](ctx, s, p, "targetHttpsProxies")
	if err != nil {
		return nil, err
	}
	// These are always global.
	if err := pages(ctx, s.compute, "/projects/"+url.PathEscape(p.ID)+"/global/targetSslProxies", nil, func(page struct {
		Items []proxy `json:"items"`
	}) {
		proxies = append(proxies, page.Items...)
	}); err != nil {
		return nil, err
	}
	if len(proxies) == 0 {
		return nil, nil
	}
	rules, err := aggregated[struct {
		Target  string `json:"target"`
		Address string `json:"IPAddress"`
	}](ctx, s, p, "forwardingRules")
	if err != nil {
		return nil, err
	}
	addresses := map[string][]string{}
	for _, r := range rules {
		addresses[place(r.Target)] = append(addresses[place(r.Target)], r.Address)
	}
	out := map[string]balancer{}
	for _, x := range proxies {
		// The console calls a load balancer by the name of its URL map, or of its
		// backend service if it has none.
		b := balancer{name: last(x.URLMap)}
		if b.name == "" {
			b.name = last(x.Service)
		}
		if b.name == "" {
			b.name = x.Name
		}
		at := place(x.SelfLink)
		b.addresses = addresses[at]
		slices.SortFunc(b.addresses, func(a, b string) int { // IPv4 first
			if six := strings.Contains(a, ":"); six != strings.Contains(b, ":") {
				if six {
					return 1
				}
				return -1
			}
			return strings.Compare(a, b)
		})
		b.addresses = slices.Compact(b.addresses)
		if x.CertificateMap == "" { // a map takes the place of the list
			for _, c := range x.Certificates {
				b.certificates = append(b.certificates, place(c))
			}
		}
		out[at] = b
	}
	return out, nil
}

// certificateMaps returns the proxies that really use each certificate map. The
// keys and the values are places.
func (s *session) certificateMaps(ctx context.Context, p project) (map[string][]string, error) {
	out := map[string][]string{}
	var unreachable []string
	err := pages(ctx, s.manager, "/projects/"+url.PathEscape(p.ID)+"/locations/-/certificateMaps", nil, func(page struct {
		Maps        []certificateMap `json:"certificateMaps"`
		Unreachable []string         `json:"unreachable"`
	}) {
		unreachable = append(unreachable, page.Unreachable...)
		for _, m := range page.Maps {
			proxies := []string{}
			for _, t := range m.Targets {
				proxies = append(proxies, place(t.HTTPS+t.SSL)) // only one is set
			}
			out[place(m.Name)] = proxies
		}
	})
	if err == nil && len(unreachable) > 0 {
		err = errors.New("Certificate Manager could not reach every location of the certificate maps")
	}
	return out, err
}

func (s *session) fromCompute(p project, c sslCertificate, balancers map[string]balancer) held {
	at := place(c.SelfLink)
	h := held{
		id:      computeHost + "projects/" + p.ID + "/" + at,
		project: p, region: region(at), name: c.Name, names: c.Names, endsAt: c.ExpireTime, automatic: c.Type == "MANAGED", now: s.now,
	}
	h.pem(c.Certificate)
	for _, b := range balancers {
		if slices.Contains(b.certificates, at) {
			h.use(b.String(), len(b.addresses) > 0)
		}
	}
	if !h.automatic {
		return h
	}
	if len(h.names) == 0 {
		h.names = c.Managed.Domains
	}
	for _, domain := range slices.Sorted(maps.Keys(c.Managed.DomainStatus)) {
		if fix := domainFix(domain, c.Managed.DomainStatus[domain]); fix != "" {
			h.fixes = append(h.fixes, fix)
		}
	}
	switch c.Managed.Status {
	case "RENEWAL_FAILED":
		h.renewalFailed = true
	case "PROVISIONING_FAILED_PERMANENTLY":
		h.gaveUp = true
	case "PROVISIONING_FAILED":
		// Google may also say this for a while when nothing is wrong, which is of
		// no interest as long as there is a certificate.
		h.stuck = h.endsAt == nil
	case "PROVISIONING":
		h.working, h.stuck = true, len(h.fixes) > 0
	}
	return h
}

func domainFix(domain, status string) string {
	switch status {
	case "FAILED_NOT_VISIBLE":
		return "Point the DNS of " + domain + " to a load balancer that uses this certificate, on port 443."
	case "FAILED_CAA_CHECKING", "FAILED_CAA_FORBIDDEN":
		return "Check that the CAA records of " + domain + " can be read and allow the CA that Google uses."
	case "FAILED_RATE_LIMITED":
		return "The CA got too many requests for " + domain + "."
	}
	return ""
}

func (s *session) fromManager(p project, c managed, balancers map[string]balancer, maps map[string][]string) held {
	at := place(c.Name)
	h := held{
		id:      managerHost + "projects/" + p.ID + "/locations/" + at,
		project: p, region: region(at), name: last(c.Name), names: c.Names, endsAt: c.ExpireTime, now: s.now,
	}
	h.pem(c.Certificate)
	useProxy := func(proxy string, live bool) {
		if b, ok := balancers[proxy]; ok {
			h.use(b.String(), live || len(b.addresses) > 0)
		} else {
			h.use("load balancer proxy "+last(proxy), true)
		}
	}
	for proxy, b := range balancers {
		if slices.Contains(b.certificates, at) {
			useProxy(proxy, false)
		}
	}
	for _, u := range c.UsedBy {
		parts := strings.Split(place(u.Name), "/")
		switch {
		case len(parts) > 2 && parts[1] == "certificateMaps":
			proxies := maps[strings.Join(parts[:3], "/")]
			for _, proxy := range proxies { // only those that have an address
				useProxy(proxy, true)
			}
			if len(proxies) == 0 {
				h.use("certificate map "+parts[2]+" (no load balancer)", false)
			}
		case len(parts) > 2 && (parts[1] == "targetHttpsProxies" || parts[1] == "targetSslProxies"):
			useProxy(place(u.Name), false)
		case len(parts) > 2:
			h.use(kindOf(parts[1])+" "+last(u.Name), true)
		default:
			h.use(u.Name, true)
		}
	}
	if c.Scope == "EDGE_CACHE" && len(h.users) == 0 {
		// Whether usedBy covers Media CDN is not documented.
		h.use("made for Media CDN", true)
	}

	var problem issue
	var state string
	switch {
	case c.Managed != nil:
		h.automatic, h.private, state, problem = true, c.Managed.Issuance != "", c.Managed.State, c.Managed.Issue
		if len(h.names) == 0 {
			h.names = c.Managed.Domains
		}
		for _, a := range c.Managed.Attempts {
			if a.State == "FAILED" {
				h.fixes = append(h.fixes, a.fix())
			}
		}
	case c.Identity != nil:
		h.automatic, h.private, state, problem = true, true, c.Identity.State, c.Identity.Issue
		h.title = c.Identity.Identity
	}
	if len(h.fixes) == 0 && problem.Details != "" {
		h.fixes = append(h.fixes, sentence(problem.Details))
	}
	h.gaveUp = state == "FAILED"
	h.working = state == "PROVISIONING"
	h.stuck = len(h.fixes) > 0 && problem.Reason != "RATE_LIMITED"
	return h
}

func (a attempt) fix() string {
	cname := a.Troubleshooting.CNAME
	switch {
	case a.FailureReason == "CONFIG" && cname.Name != "" && slices.Contains(a.Troubleshooting.Issues, "CNAME_MISMATCH"):
		return "Check that this DNS record exists: " + strings.TrimSuffix(cname.Name, ".") + " CNAME " + strings.TrimSuffix(cname.Expected, ".") + "."
	case a.FailureReason == "CAA":
		return domainFix(a.Domain, "FAILED_CAA_FORBIDDEN")
	case a.FailureReason == "RATE_LIMITED":
		return domainFix(a.Domain, "FAILED_RATE_LIMITED")
	case a.Details != "":
		return a.Domain + ": " + sentence(a.Details)
	}
	return domainFix(a.Domain, "FAILED_NOT_VISIBLE")
}

func sentence(s string) string {
	return strings.TrimSuffix(strings.Join(strings.Fields(s), " "), ".") + "."
}

var kindNames = map[string]string{
	"gateways": "gateway", "edgeCacheServices": "Media CDN service", "backendAuthenticationConfigs": "backend authentication",
}

func kindOf(collection string) string {
	if name := kindNames[collection]; name != "" {
		return name
	}
	return collection
}

// parse returns the first certificate of a chain, or nil.
func parse(chain string) *x509.Certificate {
	block, _ := pem.Decode([]byte(chain))
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return c
}
