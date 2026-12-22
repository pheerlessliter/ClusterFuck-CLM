package certs

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"net/url"
)

// P256 is how KeyType names the keys that Chrome will not accept for CAs.
const P256 = "ECDSA P-256"

func nameHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func caURL(c *x509.Certificate) string {
	for _, s := range c.IssuingCertificateURL {
		if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && len(s) <= 1000 {
			return clean(s)
		}
	}
	return ""
}

// CA is the certificate of a CA.
type CA struct {
	SHA256      string
	Name        string // what Certificate.Issuer is for a certificate from it
	KeyType     string
	SubjectHash string
	SubjectKey  string // in hex, or empty
	CAURL       string // of the CA above it
	PEM         string
}

func CAFromX509(c *x509.Certificate) CA {
	sum := sha256.Sum256(c.Raw)
	return CA{
		SHA256: hex.EncodeToString(sum[:]), Name: DisplayName(c), KeyType: KeyType(c),
		SubjectHash: nameHash(c.RawSubject), SubjectKey: hex.EncodeToString(c.SubjectKeyId), CAURL: caURL(c),
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
	}
}

func KeyType(c *x509.Certificate) string { return describeKey(c.PublicKey, c.PublicKeyAlgorithm) }

// DisplayName is the name of a CA, from its own certificate.
func DisplayName(c *x509.Certificate) string { return readableName(c.Subject) }

// ParseCAs reads what a CA publishes at the address in its certificates: one
// certificate in DER or PEM, or several in a PKCS #7 file.
func ParseCAs(data []byte) ([]*x509.Certificate, error) {
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	if c, err := x509.ParseCertificate(data); err == nil {
		return []*x509.Certificate{c}, nil
	}
	var outer struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(data, &outer); err != nil {
		return nil, err
	}
	var signed struct {
		Version      int
		Digests      asn1.RawValue
		Content      asn1.RawValue
		Certificates asn1.RawValue `asn1:"optional,tag:0"`
	}
	// A RawValue keeps the explicit tag, and its Bytes are what is inside.
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &signed); err != nil {
		return nil, err
	}
	return x509.ParseCertificates(signed.Certificates.Bytes)
}

// IsIssuer reports whether ca signed c.
func IsIssuer(c, ca *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, ca.RawSubject) && c.CheckSignatureFrom(ca) == nil
}
