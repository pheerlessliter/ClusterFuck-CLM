// Package paloalto reads the certificates of a Palo Alto Networks firewall or
// Panorama, and what uses them. If an admin allows it, it also renews those of
// a firewall, which makes and keeps the private keys itself.
// API reference: https://docs.paloaltonetworks.com/ngfw/api
package paloalto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

const (
	// The configuration of a large Panorama takes a while to send.
	requestTimeout = 5 * time.Minute
	maxConfig      = 1 << 30
	maxAnswer      = 16 << 20
)

// Kind describes a firewall or Panorama. control can refuse addresses, as in
// net.Dialer, and roots are the CAs to trust, or nil for those of the system.
func Kind(control func(network, address string, c syscall.RawConn) error, roots *x509.CertPool) integrations.Kind {
	return integrations.Kind{
		ID:          "paloalto",
		Name:        "Palo Alto Networks",
		Category:    integrations.CategoryEdge,
		Description: "Reads the certificates of a firewall, or of the templates in Panorama, and shows what uses them. Can also renew them on a firewall, where the private key never leaves it.",
		Permissions: []integrations.Permission{
			{Name: "XML API: Configuration", Why: "Reads the certificates and what uses them."},
			{Name: "XML API: Operational Requests", Why: "Reads the state of the firewall or Panorama."},
			{Name: "XML API: Commit, Import and Export", Why: "Installs renewed certificates.", When: "you turn on installing"},
		},
		Fields: []integrations.Field{
			{Name: "host", Label: "Address", Help: "Of the management interface, such as fw1.example.com. For firewalls that Panorama manages, connect Panorama. For a high-availability pair, connect one of the two."},
			{Name: "key", Label: "API key", Secret: true, Help: "Its administrator needs the XML API permissions Configuration and Operational Requests, and for renewals also Commit, Import and Export."},
			{Name: "fingerprint", Label: "SHA-256 fingerprint", Optional: true, Help: "Of the certificate of the management interface. Only needed if no CA that this server trusts issued it."},
			integrations.InstallingField,
			{Name: "admin", Label: "Administrator of the API key", Optional: true, Help: "Needed for renewals. Only changes by this administrator are committed, so use an account that nobody else works with."},
		},
		Connect: func(s map[string]string) (any, error) {
			c, err := New(s["host"], s["key"], s["fingerprint"], control, roots)
			if err != nil || s[integrations.InstallingSetting] != integrations.InstallingOn {
				return c, err
			}
			if s["admin"] == "" {
				return nil, errors.New("enter the administrator of the API key, so that nobody else's changes are committed")
			}
			return installer{Client: c, admin: s["admin"], every: 5 * time.Second}, nil
		},
	}
}

type Client struct {
	url  string
	key  string
	http *http.Client
}

var _ integrations.DeploymentLister = (*Client)(nil)

func New(host, key, fingerprint string, control func(network, address string, c syscall.RawConn) error, roots *x509.CertPool) (*Client, error) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "https://"), "/")
	u, err := url.Parse("https://" + host)
	if err != nil || u.Hostname() == "" || u.Host != host {
		return nil, errors.New("the address must look like fw1.example.com")
	}
	if strings.ContainsAny(key, "\r\n") {
		return nil, errors.New("the API key contains characters that are not allowed")
	}
	pin := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(fingerprint))
	if raw, err := hex.DecodeString(pin); err != nil || len(raw) != 0 && len(raw) != sha256.Size {
		return nil, errors.New("a SHA-256 fingerprint has 64 characters from 0 to 9 and A to F")
	}
	return &Client{url: "https://" + host + "/api/", key: key, http: &http.Client{
		Timeout: requestTimeout,
		// The key is only for this address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, Control: control}).DialContext,
			TLSHandshakeTimeout: 15 * time.Second,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // because VerifyConnection does it
				VerifyConnection:   func(s tls.ConnectionState) error { return verify(s, pin, roots) },
			},
		},
	}}, nil
}

// verify accepts a certificate from a trusted CA, or the one with the
// fingerprint. New management interfaces have a certificate from no CA.
func verify(s tls.ConnectionState, pin string, roots *x509.CertPool) error {
	leaf := s.PeerCertificates[0]
	sha := fingerprint(leaf)
	if sha == pin {
		return nil
	}
	pool := x509.NewCertPool()
	for _, c := range s.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: s.ServerName, Roots: roots, Intermediates: pool})
	if err != nil {
		return fmt.Errorf("its certificate is not trusted: %w. The SHA-256 fingerprint is %s. If the firewall shows the same one, enter it in the settings", err, sha)
	}
	return nil
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// refusal is an answer that says no, so nothing happened.
type refusal struct{ reason string }

func (r refusal) Error() string { return r.reason }

// message is text that comes as is, or as one or more lines.
type message struct {
	Text  string   `xml:",chardata"`
	Lines []string `xml:"line"`
	Msg   *message `xml:"msg"`
}

func (m *message) String() string {
	if m == nil {
		return ""
	}
	text := strings.Join(strings.Fields(m.Text+" "+strings.Join(m.Lines, " ")+" "+m.Msg.String()), " ")
	if len(text) > 1000 {
		text = strings.ToValidUTF8(text[:1000], "") + "…"
	}
	return text
}

type file struct{ name, content string }

// send returns the body of an answer, which the caller closes.
func (c *Client) send(ctx context.Context, form url.Values, upload *file) (io.ReadCloser, error) {
	body, content := io.Reader(strings.NewReader(form.Encode())), "application/x-www-form-urlencoded"
	address := c.url
	if upload != nil {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		part, err := w.CreateFormFile("file", upload.name)
		if err != nil {
			return nil, err
		}
		io.WriteString(part, upload.content)
		if err := w.Close(); err != nil {
			return nil, err
		}
		body, content, address = &b, w.FormDataContentType(), address+"?"+form.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", content)
	req.Header.Set("X-PAN-KEY", c.key)
	res, err := c.http.Do(req)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		return nil, fmt.Errorf("the firewall could not be reached: %w", err)
	}
	if res.StatusCode/100 == 2 {
		return res.Body, nil
	}
	defer res.Body.Close()
	var answer struct {
		Msg    *message `xml:"msg"`
		Result *message `xml:"result"`
	}
	xml.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(&answer)
	reason := strings.TrimSpace(answer.Msg.String() + " " + answer.Result.String())
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return nil, refusal{strings.TrimSpace("the API key was refused, or its administrator may not do this. " + reason)}
	}
	err = fmt.Errorf("the firewall answered with status %d. %s", res.StatusCode, reason)
	if res.StatusCode/100 == 4 {
		err = refusal{err.Error()}
	}
	return nil, err
}

// call puts what is inside the result element in out, unless that is nil.
func (c *Client) call(ctx context.Context, form url.Values, upload *file, out any) error {
	body, err := c.send(ctx, form, upload)
	if err != nil {
		return err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxAnswer))
	if err != nil {
		return fmt.Errorf("the answer of the firewall broke off: %w", err)
	}
	return unpack(data, out)
}

func unpack(data []byte, out any) error {
	var answer struct {
		XMLName xml.Name `xml:"response"`
		Status  string   `xml:"status,attr"`
		Msg     *message `xml:"msg"`
		Result  struct {
			Inner []byte `xml:",innerxml"`
		} `xml:"result"`
	}
	if err := xml.Unmarshal(data, &answer); err != nil {
		return fmt.Errorf("the answer of the firewall could not be read: %w", err)
	}
	inner := append(append([]byte("<result>"), answer.Result.Inner...), "</result>"...)
	if answer.Status != "success" {
		var result message
		xml.Unmarshal(inner, &result)
		reason := strings.TrimSpace(answer.Msg.String() + " " + result.String())
		if reason == "" {
			reason = "no reason given"
		}
		return refusal{"the firewall refused: " + reason}
	}
	if out == nil {
		return nil
	}
	return xml.Unmarshal(inner, out)
}

func (c *Client) operate(ctx context.Context, vsys, command string, out any) error {
	form := url.Values{"type": {"op"}, "cmd": {command}}
	if vsys != "" && vsys != shared {
		form.Set("vsys", vsys)
	}
	return c.call(ctx, form, nil, out)
}

// system returns the name of the device and whether it is a Panorama.
func (c *Client) system(ctx context.Context) (name string, panorama bool, err error) {
	var info struct {
		Hostname string `xml:"system>hostname"`
		Model    string `xml:"system>model"`
	}
	err = c.operate(ctx, "", "<show><system><info></info></system></show>", &info)
	return info.Hostname, panoramaModel.MatchString(info.Model), err
}

var panoramaModel = regexp.MustCompile(`^(Panorama|M-)`)
