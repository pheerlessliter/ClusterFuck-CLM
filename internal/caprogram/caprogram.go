// Package caprogram reads what is publicly reported about CAs in Mozilla's bug
// tracker, which the root programs of the browsers share.
package caprogram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DefaultURL is the public Bugzilla of Mozilla.
const DefaultURL = "https://bugzilla.mozilla.org"

type Severity string

const (
	Critical Severity = "critical" // the CA loses trust, or certificates in use will be revoked
	High     Severity = "high"     // certificates were wrong, so they may be revoked
	Medium   Severity = "medium"
	Low      Severity = "low"
)

type Incident struct {
	Bug       int
	CA        string
	Title     string
	Severity  Severity
	Topics    []string
	Late      bool // certificates were revoked too late
	OpenedAt  time.Time
	ClosedAt  *time.Time
	ChangedAt time.Time
}

const (
	compliance = "CA Certificate Compliance"
	roots      = "CA Certificate Root Program"
	maxAnswer  = 32 << 20
)

type bug struct {
	ID         int        `json:"id"`
	Summary    string     `json:"summary"`
	Whiteboard string     `json:"whiteboard"`
	Component  string     `json:"component"`
	Resolution string     `json:"resolution"`
	Created    time.Time  `json:"creation_time"`
	Changed    time.Time  `json:"last_change_time"`
	Resolved   *time.Time `json:"cf_last_resolved"`
}

// Read returns every incident there is. That takes a single question, so asking
// once a day is no burden.
func Read(ctx context.Context, client *http.Client, base string) ([]Incident, error) {
	q := url.Values{
		"product":        {"CA Program"},
		"component":      {compliance, roots},
		"include_fields": {"id,summary,whiteboard,component,resolution,creation_time,last_change_time,cf_last_resolved"},
		"limit":          {"0"}, // as many as it allows
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/rest/bug?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ClusterFuck-CLM")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the bug tracker answered with %s", res.Status)
	}
	var answer struct {
		Bugs []bug `json:"bugs"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(&answer); err != nil {
		return nil, fmt.Errorf("the answer of the bug tracker could not be read: %w", err)
	}
	var out []Incident
	for _, b := range answer.Bugs {
		if i, ok := b.incident(); ok {
			out = append(out, i)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the bug tracker listed no incidents")
	}
	return out, nil
}

var (
	tag        = regexp.MustCompile(`\[([a-z0-9-]+)[^\]]*\]`)
	distrust   = regexp.MustCompile(`(?i)\bdistrust`)
	compromise = regexp.MustCompile(`(?i)compromis`)
	ofCA       = regexp.MustCompile(`(?i)\b(intermediates?|roots?|(sub|issuing|subordinate)[ -]?cas?|ca (private )?keys?)\b`)
	tls        = regexp.MustCompile(`(?i)\b(tls|ssl|dv|ov|ev|server)\b`)
	otherUse   = regexp.MustCompile(`(?i)s/mime|\bsmime\b|code[ -]?sign|time-?stamp`)
)

// topics are the whiteboard tags that say what an incident is about.
var topics = []struct {
	tag, name string
	severity  Severity
}{
	{"ca-misissuance", "Wrong CA certificate", Critical},
	{"ca-revocation-delay", "CA certificate revoked late", Critical},
	{"leaf-revocation-delay", "Certificates revoked late", Critical},
	{"ev-misissuance", "Wrong EV certificates", High},
	{"ov-misissuance", "Wrong OV certificates", High},
	{"dv-misissuance", "Wrong DV certificates", High},
	{"audit-failure", "Audit missing", High},
	{"smime-misissuance", "Wrong S/MIME certificates", Medium},
	{"cs-misissuance", "Wrong code signing certificates", Medium},
	{"crl-failure", "Revocation lists", Medium},
	{"ocsp-failure", "OCSP", Medium},
	{"audit-delay", "Audit late", Medium},
	{"audit-finding", "Audit finding", Low},
	{"disclosure-failure", "Disclosure", Low},
	{"policy-failure", "Policy documents", Low},
}

var ranks = []Severity{Low, Medium, High, Critical}

func (b bug) incident() (Incident, bool) {
	var tags []string
	for _, m := range tag.FindAllStringSubmatch(strings.ToLower(b.Whiteboard), -1) {
		tags = append(tags, m[1])
	}
	losesTrust := distrust.MatchString(b.Summary) || compromise.MatchString(b.Summary) && ofCA.MatchString(b.Summary)
	switch {
	case b.Resolution == "DUPLICATE" || b.Resolution == "INVALID",
		// The other component is mostly about CAs that want to be added.
		b.Component == roots && !losesTrust,
		// These are about auditors, or no incident at all.
		slices.Contains(tags, "auditor-compliance") || slices.Contains(tags, "ca-infosharing"):
		return Incident{}, false
	}
	ca, title := split(b.Summary)
	out := Incident{
		Bug: b.ID, CA: ca, Title: title, Severity: Low, Topics: []string{},
		Late:     slices.Contains(tags, "leaf-revocation-delay") || slices.Contains(tags, "ca-revocation-delay"),
		OpenedAt: b.Created, ChangedAt: b.Changed,
	}
	raise := func(s Severity) {
		if slices.Index(ranks, s) > slices.Index(ranks, out.Severity) {
			out.Severity = s
		}
	}
	// Late revocation of other certificates breaks no website.
	noWebsite := otherUse.MatchString(b.Summary) && !tls.MatchString(b.Summary)
	for _, t := range topics {
		if !slices.Contains(tags, t.tag) {
			continue
		}
		out.Topics = append(out.Topics, t.name)
		if t.tag == "leaf-revocation-delay" && noWebsite {
			raise(Medium)
		} else {
			raise(t.severity)
		}
	}
	if losesTrust {
		out.Topics = append([]string{"Loss of trust"}, out.Topics...)
		raise(Critical)
	}
	if len(out.Topics) == 0 {
		raise(Medium) // nobody has said yet what it is
	}
	if b.Resolution != "" {
		out.ClosedAt = b.Resolved
		if out.ClosedAt == nil {
			out.ClosedAt = &b.Changed
		}
	}
	return out, true
}

// split takes the CA from the front of a summary, where the rules want it.
func split(summary string) (ca, title string) {
	name, rest, ok := strings.Cut(summary, ":")
	name, rest = strings.TrimSpace(name), strings.TrimSpace(rest)
	if ok && name != "" && rest != "" && len(name) <= 60 {
		if known := Known(name); known != "" {
			return known, rest
		}
		return name, rest
	}
	if known := Known(summary); known != "" {
		return known, summary
	}
	return "Not named", summary
}

// known are the CAs that go by more than one name in the bug tracker or in
// certificates. The words are looked for in lowercase text without spaces.
var known = []struct {
	name  string
	words []string
}{
	{"Let's Encrypt", []string{"let'sencrypt", "let’sencrypt", "letsencrypt", "isrg", "internetsecurityresearchgroup"}},
	{"IdenTrust", []string{"identrust", "hydrantid", "trustid"}},
	{"DigiCert", []string{"digicert", "quovadis", "symantec", "geotrust", "thawte", "rapidssl", "verisign", "cybertrust", "baltimore"}},
	{"Amazon Trust Services", []string{"amazon"}},
	{"Google Trust Services", []string{"googletrustservices", "googletrust"}},
	{"Sectigo", []string{"sectigo", "comodo", "usertrust", "zerossl"}},
	{"GlobalSign", []string{"globalsign", "alphassl"}},
	{"GoDaddy", []string{"godaddy", "starfield"}},
	{"SSL.com", []string{"ssl.com", "sslcorp"}},
	{"Entrust", []string{"entrust"}},
	{"Microsoft PKI Services", []string{"microsoft"}},
	{"Apple", []string{"applepublic", "appleinc"}},
	{"Actalis", []string{"actalis"}},
	{"Buypass", []string{"buypass"}},
	{"Certum", []string{"certum", "asseco", "unizeto"}},
	{"D-Trust", []string{"d-trust", "dtrust"}},
	{"Telekom Security", []string{"telekomsecurity", "t-systems", "telesec", "deutschetelekom"}},
	{"HARICA", []string{"harica", "hellenicacademic"}},
	{"SwissSign", []string{"swisssign"}},
	{"Certainly", []string{"certainly"}},
	{"NETLOCK", []string{"netlock"}},
	{"eMudhra", []string{"emudhra", "emsign"}},
	{"SECOM", []string{"secom"}},
	{"Cybertrust Japan", []string{"cybertrustjapan"}},
}

// Known returns the name used here for a CA, given how a bug, a certificate or
// a platform calls it. It is empty for a CA that is not in the list.
func Known(name string) string {
	text := strings.ReplaceAll(strings.ToLower(name), " ", "")
	best, longest := "", 0
	for _, ca := range known {
		for _, w := range ca.words {
			if len(w) > longest && strings.Contains(text, w) {
				best, longest = ca.name, len(w)
			}
		}
	}
	return best
}
