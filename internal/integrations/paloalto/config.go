package paloalto

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// shared is the scope of what every virtual system can use.
const shared = "shared"

// scope is where in a configuration a name is defined.
type scope struct {
	template string // only in Panorama: a template or template stack
	vsys     string // or shared, or empty for the device itself
}

func (s scope) String() string {
	if s.template == "" {
		return s.vsys
	}
	return "template " + s.template + "/" + s.vsys
}

type object struct {
	scope
	name string
}

type certificate struct {
	object
	pem               string
	ca, key, hardware bool
}

type use struct {
	scope
	path []string // elements; those of entries are "entry:" and the name
	name string   // of the certificate or profile, maybe
}

type config struct {
	certificates map[object]*certificate
	profiles     map[object]string // to the name of a certificate
	uses         []use
}

const entry = "entry:"

// read goes through a configuration without keeping it, because it can be huge
// and has much that is nobody's business here.
func read(in io.Reader) (*config, error) {
	c := &config{certificates: map[object]*certificate{}, profiles: map[object]string{}}
	d := xml.NewDecoder(in)
	var path []string
	var text strings.Builder
	status, leaf := "", false
	for {
		token, err := d.Token()
		if err == io.EOF && status != "" {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the configuration could not be read: %w", err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			name := t.Name.Local
			for _, a := range t.Attr {
				if name == "entry" && a.Name.Local == "name" {
					name = entry + a.Value
				}
				if len(path) == 0 && a.Name.Local == "status" {
					status = a.Value
				}
			}
			path, leaf = append(path, name), true
			text.Reset()
		case xml.CharData:
			if leaf {
				text.Write(t)
			}
		case xml.EndElement:
			if status != "success" && len(path) > 1 && strings.TrimSpace(text.String()) != "" {
				return nil, refusal{"the firewall refused: " + strings.TrimSpace(text.String())}
			}
			// The path starts with response, result and config.
			if leaf && len(path) > 3 && path[2] == "config" {
				c.leaf(path[3:], strings.TrimSpace(text.String()))
			}
			path, leaf = path[:len(path)-1], false
			text.Reset()
		}
	}
	if status != "success" {
		return nil, refusal{"the firewall refused to show its configuration"}
	}
	return c, nil
}

// locate takes the scope off a path.
func locate(path []string) (s scope, rest []string, ok bool) {
	for {
		if path[0] == shared {
			s.vsys = shared
			return s, path[1:], true
		}
		if path[0] == "panorama" { // Panorama's own
			s.vsys = "panorama"
			return s, path[1:], true
		}
		if path[0] != "devices" || len(path) < 4 {
			return s, nil, false
		}
		name := strings.TrimPrefix(path[3], entry)
		switch path[2] {
		case "vsys":
			s.vsys = name
			return s, path[4:], true
		case "template", "template-stack":
			if s.template != "" || len(path) < 6 || path[4] != "config" {
				return s, nil, false
			}
			s.template, path = name, path[5:]
		case "device-group":
			// Which template its certificates are from is not said there.
			return s, nil, false
		default:
			return s, path[2:], true
		}
	}
}

var mentions = regexp.MustCompile(`certificate|ssl-`)

func (c *config) leaf(path []string, text string) {
	s, rest, ok := locate(path)
	if !ok || text == "" || len(rest) == 0 {
		return
	}
	if len(rest) > 1 && rest[0] == "certificate" {
		if len(rest) != 3 {
			return
		}
		o := object{s, strings.TrimPrefix(rest[1], entry)}
		if c.certificates[o] == nil {
			c.certificates[o] = &certificate{object: o}
		}
		switch rest[2] {
		case "public-key":
			c.certificates[o].pem = text
		case "private-key":
			c.certificates[o].key = true
		case "private-key-on-hsm":
			c.certificates[o].hardware = text == "yes"
		case "ca":
			c.certificates[o].ca = text == "yes"
		}
		return
	}
	if len(rest) == 3 && rest[0] == "ssl-tls-service-profile" {
		if rest[2] == "certificate" {
			c.profiles[object{s, strings.TrimPrefix(rest[1], entry)}] = text
		}
		return
	}
	if slices.ContainsFunc(rest[max(0, len(rest)-3):], func(e string) bool { return !strings.HasPrefix(e, entry) && mentions.MatchString(e) }) {
		c.uses = append(c.uses, use{s, slices.Clone(rest), text})
	}
}

// find resolves a name as the device does: first in the same virtual system,
// then in what is shared.
func find[T any](all map[object]T, from scope, name string) (o object, ok bool) {
	for _, vsys := range []string{from.vsys, shared} {
		o = object{scope{from.template, vsys}, name}
		if _, ok := all[o]; ok {
			return o, true
		}
	}
	if from.vsys == "" { // the device can use those of any virtual system
		for _, o := range sorted(all) {
			if o.template == from.template && o.name == name {
				return o, true
			}
		}
	}
	return o, false
}

// describe says in words what a part of the configuration is.
func (u use) describe() string {
	after := func(element string) (string, bool) {
		i := slices.Index(u.path, element)
		if i < 0 || i+1 == len(u.path) {
			return "", i >= 0
		}
		name, _ := strings.CutPrefix(u.path[i+1], entry)
		return " " + name, true
	}
	for _, k := range []struct{ element, text string }{
		{"global-protect-portal", "GlobalProtect portal"},
		{"global-protect-gateway", "GlobalProtect gateway"},
		{"gateway", "VPN gateway"},
	} {
		if name, ok := after(k.element); ok {
			return k.text + name
		}
	}
	switch name, rule := after("rules"); {
	case rule && slices.Contains(u.path, "decryption"):
		return "decryption rule" + name
	case slices.Contains(u.path, "ssl-decrypt"):
		return "decryption"
	case slices.Contains(u.path, "captive-portal"):
		return "authentication portal"
	case slices.Contains(u.path, "deviceconfig"):
		return "management interface"
	}
	var words []string
	for _, e := range u.path {
		words = append(words, strings.TrimPrefix(e, entry))
	}
	return strings.Join(words, " ")
}

func (c *Client) config(ctx context.Context) (*config, error) {
	body, err := c.send(ctx, url.Values{"type": {"config"}, "action": {"show"}, "xpath": {"/config"}}, nil)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return read(io.LimitReader(body, maxConfig))
}

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (skipped int, err error) {
	device, panorama, err := c.system(ctx)
	if err != nil {
		return 0, err
	}
	running, err := c.config(ctx)
	if err != nil {
		return 0, err
	}

	// What uses each certificate or profile, directly.
	direct := map[string][]string{}
	add := func(id string, u use) {
		if text := u.describe(); !slices.Contains(direct[id], text) {
			direct[id] = append(direct[id], text)
		}
	}
	for _, u := range running.uses {
		if slices.ContainsFunc(u.path, func(e string) bool { return e == "ssl-tls-service-profile" }) {
			if o, ok := find(running.profiles, u.scope, u.name); ok {
				add(profileID(o), u)
			}
		} else if o, ok := find(running.certificates, u.scope, u.name); ok {
			add(certificateID(o), u)
		}
	}

	byProfile, missing := map[object]bool{}, []string{}
	put := func(id string, o object, what string, cert *certificate, installable bool) error {
		leaf, err := first(cert.pem)
		if err != nil {
			skipped++
			return nil
		}
		uses := direct[id]
		slices.Sort(uses)
		where := []string{device}
		if o.template != "" {
			where = append(where, "template "+o.template)
		}
		if o.vsys != shared && o.vsys != "vsys1" && o.vsys != "panorama" {
			where = append(where, o.vsys)
		}
		d := integrations.Deployment{
			ExternalID: id, Name: mainName(leaf, cert.name), Names: leaf.DNSNames,
			Place:        strings.Join(where, ", ") + ": " + strings.Join(append(uses, what), ", "),
			Certificates: []*x509.Certificate{leaf},
			Renewal:      integrations.Renewal{State: integrations.RenewalIdle},
			// Panorama does not say which rules use a certificate of a template.
			Unused:      len(uses) == 0 && !panorama,
			Installable: installable && !panorama && !cert.hardware && renewable(leaf) == nil,
		}
		return save(d)
	}
	for _, o := range sorted(running.profiles) {
		in, ok := find(running.certificates, o.scope, running.profiles[o])
		if !ok {
			missing = append(missing, o.name)
			continue
		}
		byProfile[in] = true
		if err := put(profileID(o), o, "profile "+o.name, running.certificates[in], true); err != nil {
			return skipped, err
		}
	}
	for _, o := range sorted(running.certificates) {
		cert, id := running.certificates[o], certificateID(o)
		// Without a key it is only there to be trusted.
		if cert.pem == "" || !cert.key && !cert.hardware || cert.ca || byProfile[o] && len(direct[id]) == 0 {
			continue
		}
		if err := put(id, o, "certificate "+o.name, cert, false); err != nil {
			return skipped, err
		}
	}
	if len(missing) > 0 {
		return skipped, &integrations.Incomplete{
			Reason: "The certificate of these profiles was not found, maybe because it is in another template: " + strings.Join(missing, ", "),
			Unread: func(id string) bool {
				_, name, ok := strings.Cut(id, "/profile/")
				return ok && slices.Contains(missing, name)
			},
		}
	}
	return skipped, nil
}

func profileID(o object) string     { return o.scope.String() + "/profile/" + o.name }
func certificateID(o object) string { return o.scope.String() + "/certificate/" + o.name }

func sorted[T any](all map[object]T) []object {
	var out []object
	for o := range all {
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b object) int { return strings.Compare(certificateID(a), certificateID(b)) })
	return out
}

// first reads the first certificate. The others are its chain.
func first(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("the certificate is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func mainName(c *x509.Certificate, fallback string) string {
	switch {
	case c.Subject.CommonName != "":
		return strings.ToLower(c.Subject.CommonName)
	case len(c.DNSNames) > 0:
		return strings.ToLower(c.DNSNames[0])
	}
	return fallback
}
