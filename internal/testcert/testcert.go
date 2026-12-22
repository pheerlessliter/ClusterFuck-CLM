// Package testcert makes throwaway certificates for tests.
package testcert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

func NewCA(t testing.TB) *CA {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root", Organization: []string{"Test CA"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(87600 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))(t)
	return &CA{must(x509.ParseCertificate(der))(t), key}
}

// NewCAOn makes a root with a key on the curve.
func NewCAOn(t testing.TB, name string, curve elliptic.Curve) *CA {
	return newCA(t, name, curve, nil)
}

// Sub makes a CA below this one.
func (ca *CA) Sub(t testing.TB, name string, curve elliptic.Curve) *CA {
	return newCA(t, name, curve, ca)
}

func newCA(t testing.TB, name string, curve elliptic.Curve, above *CA) *CA {
	key := must(ecdsa.GenerateKey(curve, rand.Reader))(t)
	tmpl := &x509.Certificate{
		SerialNumber: must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100)))(t), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(87600 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if above == nil {
		above = &CA{tmpl, key}
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, above.Cert, key.Public(), above.Key))(t)
	return &CA{must(x509.ParseCertificate(der))(t), key}
}

// PEM is the certificate of the CA itself.
func (ca *CA) PEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
}

func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return pool
}

type Options struct {
	Names     []string
	RSA       bool
	NotBefore time.Time // defaults to an hour ago
	NotAfter  time.Time // defaults to 90 days from now
	CAURL     string    // where the certificate of the CA is
}

func (ca *CA) Issue(t testing.TB, o Options) tls.Certificate {
	var key crypto.Signer = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))(t)
	if o.RSA {
		key = must(rsa.GenerateKey(rand.Reader, 2048))(t)
	}
	if o.NotBefore.IsZero() {
		o.NotBefore = time.Now().Add(-time.Hour)
	}
	if o.NotAfter.IsZero() {
		o.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100)))(t),
		DNSNames:     o.Names, NotBefore: o.NotBefore, NotAfter: o.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if o.CAURL != "" {
		tmpl.IssuingCertificateURL = []string{o.CAURL}
	}
	if len(o.Names) > 0 {
		tmpl.Subject.CommonName = o.Names[0]
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key))(t)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: must(x509.ParseCertificate(der))(t)}
}

// Precertificate is what the CA logs before it issues c.
func (ca *CA) Precertificate(t testing.TB, c *x509.Certificate) *x509.Certificate {
	tmpl := *c
	tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: asn1.NullBytes}}
	der := must(x509.CreateCertificate(rand.Reader, &tmpl, ca.Cert, c.PublicKey, ca.Key))(t)
	return must(x509.ParseCertificate(der))(t)
}

// Answer issues what a PEM certificate signing request asks for.
func (ca *CA) Answer(csr string, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(csr))
	if block == nil {
		return nil, errors.New("not PEM")
	}
	in, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, Subject: in.Subject, DNSNames: in.DNSNames, IPAddresses: in.IPAddresses, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca.Cert, in.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func PEM(c tls.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))
}

func must[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}
