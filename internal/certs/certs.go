// Package certs turns X.509 certificates into inventory records.
package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Certificate struct {
	SHA256             string
	Name               string
	DNSNames           []string
	NameKey            string
	Subject            string
	Issuer             string
	Serial             string
	NotBefore          time.Time
	NotAfter           time.Time
	KeyType            string
	SignatureAlgorithm string
	PEM                string
	PublicKey          string // see PublicKeyID

	// These lead to the certificate of the CA.
	IssuerHash   string
	AuthorityKey string // in hex, or empty
	CAURL        string // where the CA says that its certificate is, or empty
	SelfSigned   bool
	X509         *x509.Certificate
}

// ErrPrivateKey is returned when the input contains a private key.
var ErrPrivateKey = errors.New("this contains a private key; remove it and import only the certificates")

// ParsePEM reads every certificate in the input, dropping repeats. It fails as
// a whole if any part is unusable, so an import is never half done.
func ParsePEM(data []byte) ([]*Certificate, error) {
	// Checked on the raw text too, so a damaged key block is still caught.
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return nil, ErrPrivateKey
	}
	var out []*Certificate
	seen := map[string]bool{}
	for n := 1; ; n++ {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("block %d is a %q, not a certificate", n, block.Type)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d could not be read: %w", n, err)
		}
		if c := FromX509(parsed); !seen[c.SHA256] {
			seen[c.SHA256] = true
			out = append(out, c)
		}
	}
	if bytes.Contains(data, []byte("-----BEGIN")) {
		return nil, errors.New("the input ends with a damaged or incomplete PEM block")
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificates found")
	}
	return out, nil
}

func FromX509(c *x509.Certificate) *Certificate {
	sum := sha256.Sum256(c.Raw)
	out := &Certificate{
		SHA256:             hex.EncodeToString(sum[:]),
		DNSNames:           []string{},
		Subject:            clean(c.Subject.String()),
		Issuer:             issuer(c),
		Serial:             fmt.Sprintf("%x", c.SerialNumber),
		NotBefore:          c.NotBefore,
		NotAfter:           c.NotAfter,
		KeyType:            describeKey(c.PublicKey, c.PublicKeyAlgorithm),
		PublicKey:          PublicKeyID(c.RawSubjectPublicKeyInfo),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		PEM:                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
		IssuerHash:         nameHash(c.RawIssuer),
		AuthorityKey:       hex.EncodeToString(c.AuthorityKeyId),
		CAURL:              caURL(c),
		SelfSigned:         bytes.Equal(c.RawIssuer, c.RawSubject),
		X509:               c,
	}
	for _, n := range c.DNSNames {
		out.DNSNames = append(out.DNSNames, strings.ToLower(clean(n)))
	}
	for _, ip := range c.IPAddresses {
		out.DNSNames = append(out.DNSNames, ip.String())
	}
	slices.Sort(out.DNSNames)
	out.DNSNames = slices.Compact(out.DNSNames)

	switch {
	case c.Subject.CommonName != "":
		out.Name = clean(c.Subject.CommonName)
	case len(out.DNSNames) > 0:
		out.Name = out.DNSNames[0]
	case out.Subject != "":
		out.Name = out.Subject
	default:
		out.Name = "Serial " + out.Serial
	}

	// RSA and ECDSA certificates for one hostname are deployed side by side,
	// so one is not a replacement for the other. A certificate with no names
	// has nothing to match on and is never treated as replaced.
	if len(out.DNSNames) > 0 {
		family, _, _ := strings.Cut(out.KeyType, " ")
		out.NameKey = family + "|" + strings.Join(out.DNSNames, ",")
	} else {
		out.NameKey = out.SHA256
	}
	return out
}

func issuer(c *x509.Certificate) string { return readableName(c.Issuer) }

func readableName(n pkix.Name) string {
	cn := clean(n.CommonName)
	org := ""
	if len(n.Organization) > 0 {
		org = clean(n.Organization[0])
	}
	if cn == "" && org == "" {
		return clean(n.String())
	}
	return issuerName(org, cn)
}

func issuerName(org, cn string) string {
	switch {
	case cn == "":
		return org
	case org == "" || strings.Contains(cn, org):
		return cn
	}
	return org + " " + cn
}

var slashAttribute = regexp.MustCompile(`/([A-Za-z]+)=`)

// ReadableIssuer turns an issuer written as /Country=US/Organization=Example/CommonName=Example CA,
// or with the short names C, O and CN, into the name that Parse would give it.
// It returns anything else as it is.
func ReadableIssuer(s string) string {
	attributes := slashAttribute.FindAllStringSubmatchIndex(s, -1)
	if len(attributes) == 0 || attributes[0][0] != 0 {
		return s
	}
	org, cn := "", ""
	for i, a := range attributes {
		end := len(s)
		if i+1 < len(attributes) {
			end = attributes[i+1][0]
		}
		value := strings.TrimSpace(s[a[1]:end])
		switch strings.ToLower(s[a[2]:a[3]]) {
		case "organization", "o":
			if org == "" {
				org = value
			}
		case "commonname", "cn":
			cn = value
		}
	}
	if org == "" && cn == "" {
		return s
	}
	return issuerName(org, cn)
}

func describeKey(key any, algorithm x509.PublicKeyAlgorithm) string {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return algorithm.String()
}

// clean drops bytes PostgreSQL cannot store. Scanned servers can present anything.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}
