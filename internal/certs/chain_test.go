package certs_test

import (
	"crypto/elliptic"
	"encoding/asn1"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

func TestParseCAs(t *testing.T) {
	a := testcert.NewCAOn(t, "Root A", elliptic.P384())
	b := a.Sub(t, "Below A", elliptic.P256())
	marshal := func(v any) []byte {
		t.Helper()
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	context := func(tag int, inside []byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inside}
	}
	set := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true}
	pkcs7 := marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, context(0, marshal(struct {
		Version      int
		Digests      asn1.RawValue
		Content      struct{ Type asn1.ObjectIdentifier }
		Certificates asn1.RawValue
		Signers      asn1.RawValue
	}{1, set, struct{ Type asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
		context(0, append(append([]byte{}, b.Cert.Raw...), a.Cert.Raw...)), set}))})

	for name, c := range map[string]struct {
		data []byte
		want int
	}{"DER": {b.Cert.Raw, 1}, "PEM": {[]byte(b.PEM()), 1}, "PKCS #7": {pkcs7, 2}} {
		got, err := certs.ParseCAs(c.data)
		if err != nil || len(got) != c.want || !got[0].Equal(b.Cert) {
			t.Errorf("%s: got %d certificates, %v", name, len(got), err)
		}
	}
	for _, bad := range [][]byte{nil, []byte("<html>"), pkcs7[:40]} {
		if got, err := certs.ParseCAs(bad); err == nil {
			t.Errorf("%q gave %d certificates", bad, len(got))
		}
	}
}
