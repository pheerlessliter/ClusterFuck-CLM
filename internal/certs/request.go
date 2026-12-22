package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

// KeyTypes are the kinds of key that can be made here, the default first. The
// names are the same as in Certificate.KeyType.
var KeyTypes = []string{"ECDSA P-256", "ECDSA P-384", "RSA 2048", "RSA 3072", "RSA 4096"}

// Request is a certificate signing request.
type Request struct {
	Names     []string // the main one first
	KeyType   string
	PublicKey string
	PEM       string
}

var hostname = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CleanNames checks names for a certificate and drops repeats.
func CleanNames(in []string) ([]string, error) {
	out := []string{}
	for _, name := range in {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if name == "" {
			continue
		}
		if ip := net.ParseIP(name); ip != nil {
			name = ip.String()
		} else if len(name) > 253 || !hostname.MatchString(name) {
			return nil, fmt.Errorf("%q is not a hostname", name)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("enter at least one hostname")
	}
	if len(out) > 100 {
		return nil, errors.New("a certificate can have at most 100 names here")
	}
	return out, nil
}

// PublicKeyID tells which key a certificate or request is for.
func PublicKeyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// NewRequest makes a private key and a request for it.
func NewRequest(names []string, kind string) (*Request, []byte, error) {
	var key crypto.Signer
	var err error
	switch kind {
	case "ECDSA P-256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ECDSA P-384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "RSA 2048", "RSA 3072", "RSA 4096":
		var bits int
		fmt.Sscanf(kind, "RSA %d", &bits)
		key, err = rsa.GenerateKey(rand.Reader, bits)
	default:
		return nil, nil, fmt.Errorf("a key of type %q cannot be made here", kind)
	}
	if err != nil {
		return nil, nil, err
	}
	template := &x509.CertificateRequest{}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, n)
		}
		if template.Subject.CommonName == "" && len(n) <= 64 {
			template.Subject.CommonName = n
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	r, err := ParseRequest(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	return r, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), err
}

// ParseRequest reads a request that someone made elsewhere.
func ParseRequest(data []byte) (*Request, error) {
	if strings.Contains(string(data), "PRIVATE KEY") {
		return nil, errors.New("this contains a private key; remove it and send only the request")
	}
	block, rest := pem.Decode(data)
	if block == nil || !strings.HasSuffix(block.Type, "CERTIFICATE REQUEST") {
		return nil, errors.New("this is not a PEM certificate signing request")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("send one certificate signing request at a time")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the certificate signing request could not be read: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the certificate signing request is damaged: %w", err)
	}
	names := []string{csr.Subject.CommonName}
	names = append(names, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		names = append(names, ip.String())
	}
	if names, err = CleanNames(names); err != nil {
		return nil, fmt.Errorf("the certificate signing request: %w", err)
	}
	if key, ok := csr.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < 2048 {
		return nil, errors.New("RSA keys need at least 2048 bits")
	}
	return &Request{
		Names: names, KeyType: describeKey(csr.PublicKey, csr.PublicKeyAlgorithm), PublicKey: PublicKeyID(csr.RawSubjectPublicKeyInfo),
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: block.Bytes})),
	}, nil
}
