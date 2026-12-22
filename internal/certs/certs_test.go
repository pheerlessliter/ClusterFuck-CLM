package certs_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

func TestParsePEM(t *testing.T) {
	ca := testcert.NewCA(t)
	a := ca.Issue(t, testcert.Options{Names: []string{"B.example.com", "a.example.com"}})
	b := ca.Issue(t, testcert.Options{Names: []string{"a.example.com", "b.example.com"}, RSA: true})

	got, err := certs.ParsePEM([]byte("comment\n" + testcert.PEM(a) + testcert.PEM(b) + testcert.PEM(a)))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d certificates, want 2 with the repeat dropped", len(got))
	}
	if want := []string{"a.example.com", "b.example.com"}; !slices.Equal(got[0].DNSNames, want) {
		t.Errorf("names = %v, want %v", got[0].DNSNames, want)
	}
	if got[0].Issuer != "Test CA Test Root" || got[0].KeyType != "ECDSA P-256" || got[1].KeyType != "RSA 2048" {
		t.Errorf("got issuer %q, key types %q and %q", got[0].Issuer, got[0].KeyType, got[1].KeyType)
	}
	if got[0].NameKey == got[1].NameKey {
		t.Error("RSA and ECDSA certificates must not replace one another")
	}
}

func TestParsePEMRefuses(t *testing.T) {
	ca := testcert.NewCA(t)
	cert := testcert.PEM(ca.Issue(t, testcert.Options{Names: []string{"a.example.com"}}))
	der, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	if _, err := certs.ParsePEM([]byte(cert + key)); !errors.Is(err, certs.ErrPrivateKey) {
		t.Errorf("key after certificate: got %v", err)
	}
	if _, err := certs.ParsePEM([]byte(cert + key[:60])); !errors.Is(err, certs.ErrPrivateKey) {
		t.Errorf("damaged key: got %v", err)
	}
	for name, in := range map[string]string{
		"nothing":   "hello",
		"truncated": cert + cert[:100],
		"garbage":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("nope")})),
		"request":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("nope")})),
	} {
		if _, err := certs.ParsePEM([]byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestReadableIssuer(t *testing.T) {
	for in, want := range map[string]string{
		"/Country=US/Organization=IdenTrust/OrganizationalUnit=HydrantID Trusted Certificate Service/CommonName=HydrantID Server CA O1": "IdenTrust HydrantID Server CA O1",
		"/C=US/O=DigiCert Inc/CN=DigiCert TLS RSA CA": "DigiCert Inc DigiCert TLS RSA CA",
		"/O=Example/CN=Example CA":                    "Example CA",
		"/O=Example A/S/CN=Issuing CA":                "Example A/S Issuing CA",
		"/Country=US":                                 "/Country=US",
		"LetsEncrypt":                                 "LetsEncrypt",
		"":                                            "",
	} {
		if got := certs.ReadableIssuer(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}
