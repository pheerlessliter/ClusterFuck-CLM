package paloalto

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// installer renews the certificate of an SSL/TLS service profile. The new one
// gets a name of its own, so the one in use stays as it is until the end:
//
//  1. Start has the firewall make a key and a signing request.
//  2. Upload imports the certificate for it, which nothing uses yet.
//  3. Accept puts it in the profile and commits that, which makes it live.
type installer struct {
	*Client
	admin string
	every time.Duration // between looks at a commit
}

var _ integrations.Installer = installer{}

// The most names of each type that a firewall puts in a signing request:
// https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA1Ki000000TNebKAG
const maxNames = 4

var validName = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_. -]*$`)

type entries struct {
	Items []item `xml:"certificate>entry"`
}

type item struct {
	Name string `xml:"name,attr"`
	PEM  string `xml:"public-key"`
	CSR  string `xml:"csr"`
}

// place is a profile of a firewall.
type place struct{ vsys, profile string }

func parsePlace(id string) (p place, err error) {
	vsys, profile, ok := strings.Cut(id, "/profile/")
	if !ok || !validName.MatchString(vsys) || !validName.MatchString(profile) || strings.Contains(vsys, " ") {
		return p, fmt.Errorf("%q is not a profile whose certificate can be renewed here", id)
	}
	return place{vsys, profile}, nil
}

func (p place) xpath(rest string) string {
	if p.vsys == shared {
		return "/config/shared/" + rest
	}
	return "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='" + p.vsys + "']/" + rest
}

func (p place) profilePath() string {
	return p.xpath("ssl-tls-service-profile/entry[@name='" + p.profile + "']")
}

// prefix starts the names of the certificates that are made for a profile.
func (p place) prefix() string {
	sum := sha256.Sum256([]byte(p.vsys + "/" + p.profile))
	return "clm-" + hex.EncodeToString(sum[:4]) + "-"
}

const (
	running   = "show"
	candidate = "get"
)

// configured looks up which certificate a profile has.
func (c installer) configured(ctx context.Context, which string, p place) (string, error) {
	var out struct {
		Certificate string `xml:"entry>certificate"`
	}
	err := c.call(ctx, url.Values{"type": {"config"}, "action": {which}, "xpath": {p.profilePath()}}, nil, &out)
	if err == nil && strings.TrimSpace(out.Certificate) == "" {
		err = fmt.Errorf("the profile %s is gone or has no certificate", p.profile)
	}
	return strings.TrimSpace(out.Certificate), err
}

// serving returns the certificate that a profile uses now.
func (c installer) serving(ctx context.Context, p place) (name string, cert *x509.Certificate, err error) {
	if name, err = c.configured(ctx, running, p); err != nil {
		return "", nil, err
	}
	for _, from := range []place{p, {vsys: shared}} {
		var found entries
		if err := c.list(ctx, running, from, &found); err != nil {
			return "", nil, err
		}
		for _, i := range found.Items {
			if i.Name == name {
				cert, err = first(i.PEM)
				return name, cert, err
			}
		}
	}
	return "", nil, fmt.Errorf("the certificate %s of the profile %s was not found", name, p.profile)
}

func (c installer) list(ctx context.Context, which string, p place, out *entries) error {
	return c.call(ctx, url.Values{"type": {"config"}, "action": {which}, "xpath": {p.xpath("certificate")}}, nil, out)
}

func (c installer) Installation(ctx context.Context, id string) (out integrations.Installation, err error) {
	out.State = integrations.InstallIdle
	p, err := parsePlace(id)
	if err != nil {
		return out, err
	}
	now, old, err := c.serving(ctx, p)
	if err != nil {
		return out, err
	}
	var all entries
	if err := c.list(ctx, candidate, p, &all); err != nil {
		return out, err
	}
	// The names end with a time, so the last is the newest.
	var newest item
	for _, i := range all.Items {
		if strings.HasPrefix(i.Name, p.prefix()) && i.Name > newest.Name {
			newest = i
		}
	}
	if newest.Name == "" || newest.Name == now {
		return out, nil
	}
	if strings.TrimSpace(newest.PEM) == "" {
		text, err := c.request(ctx, p, newest.Name)
		if err != nil {
			return out, err
		}
		csr, err := certs.ParseRequest([]byte(text))
		if err != nil {
			return out, err
		}
		// One for the names of an older certificate is of no use any more.
		if !same(csr.Names, names(old)) {
			return out, nil
		}
		out.ID, out.State, out.Requests = newest.Name, integrations.InstallWants, []string{csr.PEM}
		return out, nil
	}
	cert, err := first(newest.PEM)
	if err != nil {
		return out, fmt.Errorf("the certificate %s could not be read: %w", newest.Name, err)
	}
	if time.Now().After(cert.NotAfter) {
		return out, nil // left over
	}
	out.ID, out.State, out.Question = newest.Name, integrations.InstallAsks, integrations.AskLive
	out.Detail = fmt.Sprintf("It is on the firewall as %s, but nothing uses it yet. Going live puts it in the profile %s and commits that.", newest.Name, p.profile)
	next, err := c.configured(ctx, candidate, p)
	if err != nil || next != newest.Name {
		return out, err
	}
	j, err := c.lastCommit(ctx)
	if err != nil {
		return out, err
	}
	if j.ID != 0 && j.Status != "FIN" {
		return integrations.Installation{ID: newest.Name, State: integrations.InstallWorking}, nil
	}
	// The number makes this a new question each time.
	out.Question = integrations.AskLiveWarning
	out.Detail = fmt.Sprintf("The profile %s has it, but that is not committed. The last commit was job %d and ended with %s. Going live commits it again.", p.profile, j.ID, j.Result)
	return out, nil
}

// request downloads a signing request.
func (c installer) request(ctx context.Context, p place, name string) (string, error) {
	form := url.Values{"type": {"export"}, "category": {"certificate"}, "certificate-name": {name}, "format": {"pkcs10"}, "include-key": {"no"}}
	if p.vsys != shared {
		form.Set("vsys", p.vsys)
	}
	body, err := c.send(ctx, form, nil)
	if err != nil {
		return "", err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxAnswer))
	if err != nil {
		return "", err
	}
	if bytes.Contains(data, []byte("<response")) {
		if err := unpack(data, nil); err != nil {
			return "", err
		}
		return "", errors.New("the firewall sent no signing request")
	}
	return string(data), nil
}

func names(c *x509.Certificate) []string {
	all := []string{c.Subject.CommonName}
	all = append(all, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		all = append(all, ip.String())
	}
	out, _ := certs.CleanNames(all)
	return out
}

func same(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

type generate struct {
	XMLName   xml.Name `xml:"request"`
	SignedBy  string   `xml:"certificate>generate>signed-by"`
	Name      string   `xml:"certificate>generate>certificate-name"`
	Common    string   `xml:"certificate>generate>name"`
	RSA       int      `xml:"certificate>generate>algorithm>RSA>rsa-nbits,omitempty"`
	ECDSA     int      `xml:"certificate>generate>algorithm>ECDSA>ecdsa-nbits,omitempty"`
	Digest    string   `xml:"certificate>generate>digest"`
	Hostnames []string `xml:"certificate>generate>hostname>member,omitempty"`
	IPs       []string `xml:"certificate>generate>ip>member,omitempty"`
}

// like asks for a signing request with the names and type of key of old.
func like(old *x509.Certificate) (g generate, err error) {
	g = generate{SignedBy: "external", Digest: "sha256", Common: old.Subject.CommonName, Hostnames: old.DNSNames}
	for _, ip := range old.IPAddresses {
		g.IPs = append(g.IPs, ip.String())
	}
	if len(g.Hostnames) > maxNames || len(g.IPs) > maxNames {
		return g, fmt.Errorf("a firewall can only ask for %d hostnames and %d IP addresses", maxNames, maxNames)
	}
	if g.Common == "" {
		if g.Common = append(append([]string{}, g.Hostnames...), append(g.IPs, "")...)[0]; g.Common == "" {
			return g, errors.New("the certificate has no name")
		}
	}
	if len(names(old)) == 0 {
		return g, errors.New("the certificate is not for a hostname or IP address")
	}
	switch key := old.PublicKey.(type) {
	case *rsa.PublicKey:
		g.RSA = max(2048, key.N.BitLen())
		if !slices.Contains([]int{2048, 3072, 4096}, g.RSA) {
			g.RSA = 2048
		}
	case *ecdsa.PublicKey:
		g.ECDSA = key.Curve.Params().BitSize
		if g.ECDSA != 256 && g.ECDSA != 384 {
			g.ECDSA = 256
		}
	default:
		return g, errors.New("a firewall cannot make a key of this type")
	}
	return g, nil
}

func renewable(old *x509.Certificate) error {
	_, err := like(old)
	return err
}

func (c installer) Start(ctx context.Context, id string) error {
	p, err := parsePlace(id)
	if err != nil {
		return err
	}
	_, old, err := c.serving(ctx, p)
	if err != nil {
		return err
	}
	g, err := like(old)
	if err != nil {
		return err
	}
	g.Name = p.prefix() + strconv.FormatInt(time.Now().Unix(), 36)
	command, err := xml.Marshal(g)
	if err != nil {
		return err
	}
	return unsure(c.operate(ctx, p.vsys, string(command), nil))
}

// unsure marks the errors after which a change may have happened.
func unsure(err error) error {
	var no refusal
	if err == nil || errors.As(err, &no) {
		return err
	}
	return &integrations.Unsure{Err: err}
}

func (c installer) Upload(ctx context.Context, id, name, certificate, chain string) error {
	p, err := parsePlace(id)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(name, p.prefix()) {
		return fmt.Errorf("%q was not made for this profile", name)
	}
	if _, err := first(certificate); err != nil {
		return err
	}
	// The firewall sends visitors what is in the file, and they have the root.
	all := strings.TrimSpace(certificate) + "\n"
	for rest := []byte(chain); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if c, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("an intermediate certificate could not be read: %w", err)
		} else if !bytes.Equal(c.RawIssuer, c.RawSubject) {
			all += string(pem.EncodeToMemory(block))
		}
	}
	// With the name of the signing request, it joins the key made for that.
	form := url.Values{"type": {"import"}, "category": {"certificate"}, "certificate-name": {name}, "format": {"pem"}}
	if p.vsys != shared {
		form.Set("vsys", p.vsys)
	}
	return unsure(c.call(ctx, form, &file{name + ".pem", all}, nil))
}

func (c installer) assign(ctx context.Context, p place, name string) error {
	return c.call(ctx, url.Values{"type": {"config"}, "action": {"set"}, "xpath": {p.profilePath()},
		"element": {"<certificate>" + name + "</certificate>"}}, nil, nil)
}

func (c installer) Accept(ctx context.Context, id string, i integrations.Installation) error {
	p, err := parsePlace(id)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(i.ID, p.prefix()) {
		return fmt.Errorf("%q was not made for this profile", i.ID)
	}
	before, err := c.configured(ctx, running, p)
	if err != nil {
		return err
	}
	if !validName.MatchString(before) {
		return fmt.Errorf("the certificate name %q is not supported", before)
	}
	next, err := c.configured(ctx, candidate, p)
	if err != nil {
		return err
	}
	if next != before && next != i.ID {
		return fmt.Errorf("someone else put the certificate %s in the profile and did not commit that yet", next)
	}
	if err := c.assign(ctx, p, i.ID); err != nil {
		return unsure(err)
	}
	// Otherwise the next commit by anyone would still make it live.
	undo := func(why error) error {
		if err := c.assign(ctx, p, before); err != nil {
			return fmt.Errorf("%w. The profile could not be set back to %s either, so the next commit there makes the new certificate live", why, before)
		}
		return why
	}
	job, err := c.commit(ctx, "Renews the certificate of the profile "+p.profile)
	if err = unsure(err); err != nil {
		var maybe *integrations.Unsure
		if errors.As(err, &maybe) {
			return err
		}
		return undo(err)
	}
	for job != 0 {
		select {
		case <-ctx.Done():
			return &integrations.Unsure{Err: fmt.Errorf("the commit takes long: %w", ctx.Err())}
		case <-time.After(c.every):
		}
		j, err := c.job(ctx, job)
		if err != nil || j.Status != "FIN" {
			continue // only the time limit ends this
		}
		if j.Result != "OK" {
			return undo(errors.New(strings.TrimSpace("the commit failed. " + j.Details.String())))
		}
		return nil
	}
	return nil
}

type commit struct {
	XMLName     xml.Name `xml:"commit"`
	Description string   `xml:"description"`
	Admins      []string `xml:"partial>admin>member"`
}

// commit returns the number of the job, or 0 if there was nothing to commit.
func (c installer) commit(ctx context.Context, description string) (int, error) {
	command, err := xml.Marshal(commit{Description: description, Admins: []string{c.admin}})
	if err != nil {
		return 0, err
	}
	var out struct {
		Job int `xml:"job"`
	}
	err = c.call(ctx, url.Values{"type": {"commit"}, "action": {"partial"}, "cmd": {string(command)}}, nil, &out)
	return out.Job, err
}

type job struct {
	ID      int      `xml:"id"`
	Type    string   `xml:"type"`
	Status  string   `xml:"status"` // PEND, ACT or FIN
	Result  string   `xml:"result"` // PEND, OK or FAIL
	Details *message `xml:"details"`
}

func (c installer) job(ctx context.Context, id int) (job, error) {
	var out struct {
		Job job `xml:"job"`
	}
	err := c.operate(ctx, "", fmt.Sprintf("<show><jobs><id>%d</id></jobs></show>", id), &out)
	return out.Job, err
}

func (c installer) lastCommit(ctx context.Context) (last job, err error) {
	var out struct {
		Jobs []job `xml:"job"`
	}
	err = c.operate(ctx, "", "<show><jobs><all></all></jobs></show>", &out)
	for _, j := range out.Jobs {
		if strings.HasPrefix(j.Type, "Commit") && j.ID > last.ID {
			last = j
		}
	}
	return last, err
}

func (c installer) Serving(ctx context.Context, id string) ([]string, error) {
	p, err := parsePlace(id)
	if err != nil {
		return nil, err
	}
	_, cert, err := c.serving(ctx, p)
	if err != nil {
		return nil, err
	}
	return []string{fingerprint(cert)}, nil
}
