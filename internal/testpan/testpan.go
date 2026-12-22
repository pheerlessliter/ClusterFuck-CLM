// Package testpan imitates the XML API of a Palo Alto Networks firewall, as far
// as its documentation and official client show it, for tests.
package testpan

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

type Certificate struct {
	Name, PEM, CSR string
	CA, NoKey      bool
}

type state struct {
	certificates map[string]Certificate
	profiles     map[string]string
}

func (s state) clone() state {
	return state{maps.Clone(s.certificates), maps.Clone(s.profiles)}
}

// Firewall is a firewall with everything in the shared scope.
type Firewall struct {
	Key, Admin string
	// Rest is more of the configuration, inside its devices element.
	Rest string
	// Polls is how often a commit is looked at before it ends.
	Polls int
	// FailCommit is the reason that the next commit fails for.
	FailCommit string

	mu                 sync.Mutex
	running, candidate state
	keys               map[string]crypto.Signer
	jobs               []*job
	Commands           []string
}

type job struct {
	id, polls    int
	result, note string
	next         state
}

func New(key, admin string) *Firewall {
	s := state{map[string]Certificate{}, map[string]string{}}
	return &Firewall{Key: key, Admin: admin, running: s, candidate: s.clone(), keys: map[string]crypto.Signer{}}
}

// Add puts certificates in the running configuration.
func (f *Firewall) Add(all ...Certificate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range all {
		f.running.certificates[c.Name] = c
		f.candidate.certificates[c.Name] = c
	}
}

func (f *Firewall) Profile(name, certificate string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running.profiles[name], f.candidate.profiles[name] = certificate, certificate
}

// Profiles returns the certificates of a profile, live and not committed.
func (f *Firewall) Profiles(name string) (running, candidate string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running.profiles[name], f.candidate.profiles[name]
}

// Certificate returns one from the configuration that is not committed.
func (f *Firewall) Certificate(name string) Certificate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.candidate.certificates[name]
}

func (s state) certs() string {
	out := "<certificate>"
	for _, name := range slices.Sorted(maps.Keys(s.certificates)) {
		c := s.certificates[name]
		out += `<entry name="` + name + `">`
		if c.PEM != "" {
			out += "<subject>" + name + "</subject><public-key>" + c.PEM + "</public-key>"
		}
		if c.CSR != "" {
			out += "<csr>" + c.CSR + "</csr>"
		}
		if !c.NoKey {
			out += "<private-key>-AQ==encrypted</private-key>"
		}
		if c.CA {
			out += "<ca>yes</ca>"
		}
		out += "</entry>"
	}
	return out + "</certificate>"
}

func (s state) profile(name string) string {
	return `<entry name="` + name + `"><protocol-settings><min-version>tls1-2</min-version></protocol-settings><certificate>` + s.profiles[name] + "</certificate></entry>"
}

func (s state) config(rest string) string {
	out := `<config version="11.1.0"><mgt-config><users><entry name="admin"><phash>secret</phash></entry></users></mgt-config><shared>` + s.certs() + "<ssl-tls-service-profile>"
	for _, name := range slices.Sorted(maps.Keys(s.profiles)) {
		out += s.profile(name)
	}
	return out + `</ssl-tls-service-profile></shared><devices><entry name="localhost.localdomain">` + rest + "</entry></devices></config>"
}

var profilePath = regexp.MustCompile(`^/config/shared/ssl-tls-service-profile/entry\[@name='([^']+)'\]$`)

func (f *Firewall) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	refuse := func(text string) {
		fmt.Fprintf(w, `<response status="error" code="13"><msg><line>%s</line></msg></response>`, text)
	}
	answer := func(result string) {
		fmt.Fprintf(w, `<response status="success" code="19"><result>%s</result></response>`, result)
	}
	if r.Header.Get("X-PAN-KEY") != f.Key {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>`)
		return
	}
	name := r.FormValue("certificate-name")
	switch r.FormValue("type") {
	case "config":
		s, path := f.candidate, r.FormValue("xpath")
		if r.FormValue("action") == "show" {
			s = f.running
		}
		profile := profilePath.FindStringSubmatch(path)
		switch {
		case r.FormValue("action") == "set" && profile != nil:
			var to struct {
				Name string `xml:",chardata"`
			}
			if err := xml.Unmarshal([]byte(r.FormValue("element")), &to); err != nil || f.candidate.certificates[to.Name].PEM == "" {
				refuse(profile[1] + " -> certificate '" + to.Name + "' is not a valid reference")
				return
			}
			f.candidate.profiles[profile[1]] = to.Name
			io.WriteString(w, `<response status="success" code="20"><msg>command succeeded</msg></response>`)
		case path == "/config":
			answer(s.config(f.Rest))
		case path == "/config/shared/certificate":
			answer(s.certs())
		case profile != nil && s.profiles[profile[1]] != "":
			answer(s.profile(profile[1]))
		default:
			io.WriteString(w, `<response status="success" code="7"><result/></response>`)
		}
	case "op":
		f.operate(r.FormValue("cmd"), answer, refuse)
	case "export":
		c := f.candidate.certificates[name]
		if c.CSR == "" || r.FormValue("format") != "pkcs10" {
			refuse("No such certificate request")
			return
		}
		io.WriteString(w, c.CSR)
	case "import":
		in, _, err := r.FormFile("file")
		if err != nil {
			refuse("No file uploaded")
			return
		}
		data, _ := io.ReadAll(in)
		block, _ := pem.Decode(data)
		if block == nil {
			refuse("Import failed. Unable to read certificate")
			return
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		key := f.keys[name]
		if err != nil || key == nil || !cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.Public()) {
			refuse("Import of " + name + " failed. Mismatched public and private keys.")
			return
		}
		f.candidate.certificates[name] = Certificate{Name: name, PEM: string(data)}
		answer("Successfully imported " + name + " into candidate configuration")
	case "commit":
		f.Commands = append(f.Commands, r.FormValue("cmd"))
		if r.FormValue("action") != "partial" || !strings.Contains(r.FormValue("cmd"), "<partial><admin><member>"+f.Admin+"</member></admin></partial>") {
			refuse("only partial commits by " + f.Admin + " are expected")
			return
		}
		j := &job{id: len(f.jobs) + 2, polls: f.Polls, result: "OK", note: "Configuration committed successfully", next: f.candidate.clone()}
		if f.FailCommit != "" {
			j.result, j.note, f.FailCommit = "FAIL", f.FailCommit, ""
		}
		f.jobs = append(f.jobs, j)
		answer(fmt.Sprintf("<msg><line>Commit job enqueued with jobid %d</line></msg><job>%d</job>", j.id, j.id))
	default:
		refuse("Illegal value for type")
	}
}

func (f *Firewall) show(j *job) string {
	status, result := "ACT", "PEND"
	if j.polls--; j.polls < 0 {
		status, result = "FIN", j.result
		if j.result == "OK" && j.next.profiles != nil {
			f.running, j.next = j.next, state{}
		}
	}
	return fmt.Sprintf("<job><id>%d</id><type>Commit</type><status>%s</status><result>%s</result><details><line>%s</line></details></job>", j.id, status, result, j.note)
}

func (f *Firewall) operate(command string, answer, refuse func(string)) {
	f.Commands = append(f.Commands, command)
	var in struct {
		Info *struct{} `xml:"system>info"`
		Jobs *struct {
			ID  int       `xml:"id"`
			All *struct{} `xml:"all"`
		} `xml:"jobs"`
		Generate *struct {
			SignedBy string   `xml:"signed-by"`
			Name     string   `xml:"certificate-name"`
			Common   string   `xml:"name"`
			RSA      int      `xml:"algorithm>RSA>rsa-nbits"`
			ECDSA    int      `xml:"algorithm>ECDSA>ecdsa-nbits"`
			Hosts    []string `xml:"hostname>member"`
			IPs      []string `xml:"ip>member"`
		} `xml:"certificate>generate"`
	}
	if err := xml.Unmarshal([]byte(command), &in); err != nil {
		refuse("Malformed Request")
		return
	}
	switch {
	case in.Info != nil:
		answer("<system><hostname>fw1</hostname><model>PA-3220</model></system>")
	case in.Jobs != nil:
		out := ""
		for _, j := range f.jobs {
			if in.Jobs.All != nil || in.Jobs.ID == j.id {
				out = f.show(j) + out
			}
		}
		answer(out)
	case in.Generate != nil && in.Generate.SignedBy == "external":
		g := in.Generate
		if len(g.Hosts) > 4 || len(g.IPs) > 4 {
			refuse("hostname can have at most 4 entries")
			return
		}
		var key crypto.Signer
		var err error
		if g.ECDSA == 256 {
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		} else {
			key, err = rsa.GenerateKey(rand.Reader, max(2048, g.RSA))
		}
		if err != nil {
			refuse(err.Error())
			return
		}
		request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: g.Common}, DNSNames: g.Hosts}
		for _, ip := range g.IPs {
			request.IPAddresses = append(request.IPAddresses, net.ParseIP(ip))
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, request, key)
		if err != nil {
			refuse(err.Error())
			return
		}
		f.keys[g.Name] = key
		f.candidate.certificates[g.Name] = Certificate{Name: g.Name, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}
		answer("Successfully generated certificate and key pair: " + g.Name)
	default:
		refuse("Unknown command")
	}
}
