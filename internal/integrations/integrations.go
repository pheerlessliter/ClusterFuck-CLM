// Package integrations defines what a connection to an outside system can do.
// The rest of the application asks for a capability and never for a vendor.
package integrations

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Field struct {
	Name     string
	Label    string
	Help     string
	Secret   bool
	Options  []string // if set, the only values allowed; the first is the default
	Optional bool
	Lines    bool // a list, so it needs room for more than one line
	// Make is for a secret that only this server needs to know, such as the key
	// of an account with a CA. It is made once, and nobody is asked for it.
	Make func() (string, error)
}

type Permission struct {
	Name string
	Why  string
	When string // if set, it is only needed then
}

// API is an interface of a system that this server calls. Version must come
// from the constant that the calls themselves use, so that it is always true.
type API struct{ Name, Version string }

// Category is the part that a system plays, to find it among many others.
type Category string

const (
	CategoryCA         Category = "certificate_authority"
	CategoryDNS        Category = "dns"
	CategoryEdge       Category = "edge"  // between the outside world and the servers
	CategoryCloud      Category = "cloud" // the certificate store of a cloud
	CategoryMonitoring Category = "monitoring"
	CategoryAlerts     Category = "alerts"
)

// Kind describes a system that can be connected.
type Kind struct {
	ID          string
	Name        string
	Category    Category
	Description string
	Fields      []Field
	// Permissions is what the credentials must be allowed to do, by the names
	// that the system itself uses, so that a person can set them up from it.
	Permissions []Permission
	// APIs are the ones it calls. Empty if the system gives them no version.
	APIs []API
	// Alerts means that Connect returns a Notifier.
	Alerts bool
	// Rare is the least default time between syncs, for a system that changes
	// slowly or limits how often it can be asked.
	Rare time.Duration
	// CA is what a connection issues certificates from, by a name that
	// caprogram.Known understands. Nil or empty if it is not a CA.
	CA func(settings map[string]string) string
	// Connect makes a client from complete settings. It does no network traffic.
	Connect func(settings map[string]string) (any, error)
}

// Certificate is one certificate as reported by an outside system.
type Certificate struct {
	ExternalID string
	X509       *x509.Certificate // nil when it is already known
	RevokedAt  *time.Time
}

// Known tells a CertificateLister what an earlier sync has already saved, so
// that it only downloads what is new.
type Known struct{ Revoked bool }

type CertificateLister interface {
	// Certificates calls save for every certificate. It returns how many
	// were left out because they could not be read.
	Certificates(ctx context.Context, known map[string]Known, save func(Certificate) error) (skipped int, err error)
}

type Domain struct {
	ExternalID string
	Name       string
	Validated  bool
	ValidUntil *time.Time
	Method     string
}

// Message is one round of alerts. Its JSON is what the webhook sends.
type Message struct {
	Title     string   `json:"title"`
	URL       string   `json:"url,omitempty"`
	Alerts    []Alert  `json:"alerts"`
	More      int      `json:"more"` // how many were left out
	Fixed     []string `json:"fixed"`
	MoreFixed int      `json:"moreFixed"`
}

type Alert struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	URL    string `json:"url,omitempty"`
	Urgent bool   `json:"urgent"`
}

type Notifier interface {
	Notify(ctx context.Context, m Message) error
}

// Zone is a public DNS zone that a system hosts.
type Zone struct {
	ExternalID string
	Name       string
	Place      string // where in the system, if it has more than one place
	// Nameservers tell the zone in use from others with the same name.
	Nameservers []string
	// Provider is who runs its nameservers, by the name that dnshost.Provider
	// uses. It is for a system that may not list them.
	Provider string
}

type ZoneLister interface {
	// Zones may return an Incomplete along with what it could read.
	Zones(ctx context.Context) ([]Zone, error)
}

// WritingSetting is the setting that lets validation records be written to the
// zones of an integration. It is off until an admin sets it to WritingOn.
const (
	WritingSetting = "dns_writing"
	WritingOff     = "off"
	WritingOn      = "on"
)

var WritingField = Field{
	Name: WritingSetting, Label: "Write validation records", Options: []string{WritingOff, WritingOn},
	Help: "Proves to a CA that a domain is yours, with a TXT record that is removed afterwards. While this is off, nothing changes in the DNS.",
}

// RecordWriter changes TXT records in the zones that a ZoneLister lists. The
// other values of a record always stay. Doing it again changes nothing.
type RecordWriter interface {
	AddTXT(ctx context.Context, z Zone, name, value string) error
	RemoveTXT(ctx context.Context, z Zone, name, value string) error
}

// Checker is for a system that has nothing to list, so that wrong settings
// still show before someone depends on it.
type Checker interface {
	Check(ctx context.Context) error
}

// LogWatcher finds certificates in the public Certificate Transparency logs.
type LogWatcher interface {
	// Watched returns the domains to look for. Each stands for its subdomains too.
	Watched() []string
	// Logged returns the next certificates for a domain. An empty position is
	// the start. A Busy error means to go on later.
	Logged(ctx context.Context, domain, position string) (LogPage, error)
}

type LogPage struct {
	Found []Logged
	Next  string // the position to go on from, even if this is the last page for now
	More  bool
}

// Logged is an entry in the logs.
type Logged struct {
	X509 *x509.Certificate // nil if it could not be read
	// Precertificate means that X509 is what the CA logged before it issued the
	// certificate. The fingerprint of the certificate is then not known.
	Precertificate bool
	RevokedAt      *time.Time
}

// Busy is the error of a system that answers no more questions for a while.
type Busy struct {
	Reason string
	For    time.Duration
}

func (e *Busy) Error() string { return e.Reason }

type DomainLister interface {
	// Domains returns every domain the system validates.
	Domains(ctx context.Context) ([]Domain, error)
}

// Deployment is a place on a platform that serves certificates.
type Deployment struct {
	ExternalID string
	Name       string // usually the main hostname
	Place      string // where on the platform
	Names      []string
	// Reported is for platforms that describe the certificates they serve but
	// do not share them.
	Reported []Reported
	// EndsAt is for platforms that only tell this much.
	EndsAt       *time.Time
	Certificates []*x509.Certificate
	// Known holds SHA-256 fingerprints, in lowercase hex, of served
	// certificates that were not downloaded because they are already known.
	Known   []string
	Renewal Renewal
	// Unused means that the platform holds the certificates but serves them
	// nowhere, so nothing breaks when they end.
	Unused bool
	// Installable means that the platform keeps the private key there, and waits
	// for someone to bring it each new certificate. An Installer can do that.
	Installable bool
}

// Reported is what a platform tells about a certificate.
type Reported struct {
	ExternalID         string
	Names              []string
	Issuer             string
	KeyType            string // RSA or ECDSA, if known
	SignatureAlgorithm string
	NotBefore          *time.Time
	NotAfter           time.Time
}

type Renewal struct {
	Automatic bool
	State     RenewalState
	Detail    string
	StartsAt  *time.Time
}

type RenewalState string

const (
	RenewalIdle        RenewalState = "idle" // nothing to do yet
	RenewalRunning     RenewalState = "running"
	RenewalNeedsAction RenewalState = "needs_action" // a person must do something
	RenewalFailed      RenewalState = "failed"
)

// Incomplete is the error for a listing that is right as far as it goes, but
// has gaps that a person should know about.
type Incomplete struct {
	Reason string
	// Unread tells whether something is missing from the listing only
	// because it could not be read.
	Unread func(externalID string) bool
}

func (e *Incomplete) Error() string { return e.Reason }

type DeploymentLister interface {
	// Deployments calls save for every deployment, including those that serve
	// nothing yet. It returns how many certificates could not be read, and may
	// return an Incomplete.
	Deployments(ctx context.Context, known func(sha256 string) (bool, error), save func(Deployment) error) (skipped int, err error)
}

// IssuingSetting is the setting that lets people request certificates through
// an integration. It is off until an admin sets it to IssuingOn.
const (
	IssuingSetting = "issuing"
	IssuingOff     = "off"
	IssuingOn      = "on"
)

var IssuingField = Field{
	Name: IssuingSetting, Label: "Request and renew certificates", Options: []string{IssuingOff, IssuingOn},
	Help: "While this is off, nothing changes in the CA. Turning it on needs credentials that may request certificates.",
}

// Issuer requests certificates from a CA.
type Issuer interface {
	// Profiles lists the kinds of certificate that can be requested.
	Profiles(ctx context.Context) ([]Profile, error)
	// Request asks for a certificate, once. An Unsure error means that the CA
	// may have accepted it anyway.
	Request(ctx context.Context, o Order) (Progress, error)
	// Progress looks up an earlier request by its ExternalID.
	Progress(ctx context.Context, externalID string) (Progress, error)
}

// Validator is an Issuer that first wants DNS records, as proof that the names
// are yours. All of it can safely be repeated.
type Validator interface {
	Issuer
	// Confirm tells the CA that the records which Progress returned are public.
	Confirm(ctx context.Context, externalID string) error
	// Complete asks for the certificate once Progress returns ProgressProven.
	Complete(ctx context.Context, externalID, csr string) (Progress, error)
}

// Record is a TXT record.
type Record struct{ Name, Value string }

type Profile struct {
	ID     string
	Name   string
	Fields []ProfileField // what the CA needs besides the names
}

type ProfileField struct {
	Name     string
	Label    string
	Options  []string // if set, the only values allowed
	Required bool
}

type Order struct {
	Reference string // shown in the CA, to find the request there
	// Profile and Fields are what was chosen at first. They are empty for the
	// renewal of a certificate that was made elsewhere.
	Profile string
	Names   []string // DNS names and IP addresses, the main one first
	Fields  map[string]string
	CSR     string // PEM
	// Replaces is the CA's own id of the certificate to renew. A CA that knows
	// how that one was made goes by it instead of Profile and Fields.
	Replaces string
}

type Progress struct {
	ExternalID string
	State      ProgressState
	Detail     string // what it waits for, or why it failed
	// Records are what the CA wants to see in the public DNS before it goes on.
	Records []Record
	// CertificateID is the CA's own id. It and PEM are set once issued.
	CertificateID string
	PEM           string // the certificate, and maybe its chain, in any order
}

type ProgressState string

const (
	ProgressWaiting ProgressState = "waiting"
	ProgressProven  ProgressState = "proven" // see Validator
	ProgressIssued  ProgressState = "issued"
	ProgressFailed  ProgressState = "failed"
)

// InstallingSetting is the setting that lets certificates be installed on a
// platform. It is off until an admin sets it to InstallingOn.
const (
	InstallingSetting = "installing"
	InstallingOff     = "off"
	InstallingOn      = "on"
)

var InstallingField = Field{
	Name: InstallingSetting, Label: "Install renewed certificates", Options: []string{InstallingOff, InstallingOn},
	Help: "While this is off, nothing changes on the platform. Turning it on needs credentials that may change certificates.",
}

// Installer puts certificates on a platform that makes the private keys itself.
// The place is the ExternalID of a Deployment.
type Installer interface {
	// Installation looks up what is going on at a place. It changes nothing.
	Installation(ctx context.Context, place string) (Installation, error)
	// Start makes the platform ask for a new certificate.
	Start(ctx context.Context, place string) error
	// Upload answers a platform that wants a certificate. All are PEM.
	Upload(ctx context.Context, place, id, certificate, chain string) error
	// Accept answers the question of an Installation with yes.
	Accept(ctx context.Context, place string, i Installation) error
	// Serving returns the SHA-256 fingerprints, in lowercase hex, of the
	// certificates that the public gets.
	Serving(ctx context.Context, place string) ([]string, error)
}

// Installation is a change under way on a platform.
type Installation struct {
	ID     string // empty when idle
	State  InstallState
	Detail string // why it failed, or the question
	// Requests are the signing requests, as PEM, one for each type of key. Any
	// of them can be answered.
	Requests []string
	Question Question
	// Unguarded means that an upload goes live without a question first.
	Unguarded bool
}

type InstallState string

const (
	InstallIdle    InstallState = "idle"
	InstallWorking InstallState = "working"
	InstallWants   InstallState = "wants_certificate"
	InstallAsks    InstallState = "asks" // see Question
	InstallFailed  InstallState = "failed"
)

type Question string

const (
	AskBefore Question = "before" // a warning before there is a certificate
	AskAfter  Question = "after"  // a warning about the certificate
	AskLive   Question = "live"   // it is on a test network, and the public is next
	// AskLiveWarning is AskLive with a warning.
	AskLiveWarning Question = "live_warning"
)

// Unsure is the error for a change that may or may not have happened, so
// repeating it could do it twice.
type Unsure struct{ Err error }

func (e *Unsure) Error() string { return e.Err.Error() }
func (e *Unsure) Unwrap() error { return e.Err }

// Split checks settings against the kind's fields and separates out the
// secret ones. Blank secrets fall back to those in old.
func (k Kind) Split(in, old map[string]string) (settings, secrets map[string]string, err error) {
	settings, secrets = map[string]string{}, map[string]string{}
	for name := range in {
		if !slices.ContainsFunc(k.Fields, func(f Field) bool { return f.Name == name && f.Make == nil }) {
			return nil, nil, fmt.Errorf("%s has no setting called %q", k.Name, name)
		}
	}
	for _, f := range k.Fields {
		v := strings.TrimSpace(in[f.Name])
		if v == "" && f.Secret {
			v = old[f.Name]
		}
		if v == "" && f.Make != nil {
			if v, err = f.Make(); err != nil {
				return nil, nil, err
			}
		}
		if v == "" && len(f.Options) > 0 {
			v = f.Options[0]
		}
		if v == "" && !f.Optional {
			return nil, nil, fmt.Errorf("%s is required", f.Label)
		}
		if len(f.Options) > 0 && !slices.Contains(f.Options, v) {
			return nil, nil, fmt.Errorf("%s must be one of: %s", f.Label, strings.Join(f.Options, ", "))
		}
		if f.Secret {
			secrets[f.Name] = v
		} else {
			settings[f.Name] = v
		}
	}
	return settings, secrets, nil
}
