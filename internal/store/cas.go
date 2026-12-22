package store

import (
	"context"
	"crypto/x509"
	"slices"
	"strings"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
)

// SaveCAs keeps the certificates of CAs, and ignores all others. Anyone can
// send them, so nothing is believed until a signature has been checked.
func SaveCAs(ctx context.Context, q Querier, in []*x509.Certificate) error {
	var cas []certs.CA
	for _, c := range in {
		if c.IsCA {
			cas = append(cas, certs.CAFromX509(c))
		}
	}
	// One lock order for everyone.
	slices.SortFunc(cas, func(a, b certs.CA) int { return strings.Compare(a.SHA256, b.SHA256) })
	for _, c := range cas {
		if _, err := q.Exec(ctx, `
			INSERT INTO ca_certificates (sha256, name, key_type, subject_hash, subject_key, ca_url, pem) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT DO NOTHING`, c.SHA256, c.Name, c.KeyType, c.SubjectHash, c.SubjectKey, c.CAURL, c.PEM); err != nil {
			return err
		}
	}
	return nil
}
