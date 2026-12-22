package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
)

// Reported is a certificate that a platform describes but does not share.
type Reported struct {
	Key                string // the same each time the platform lists it
	Name               string
	DNSNames           []string // lowercase, sorted, without repeats
	Issuer             string
	KeyType            string // these two can be empty
	SignatureAlgorithm string
	NotBefore          *time.Time
	NotAfter           time.Time
}

// sameCertificate compares r, which is only described, with c, which is known
// in full or from a precertificate. The names and the exact second of the end are all that platforms
// tell. ECDSA and RSA twins can share both.
const sameCertificate = `r.not_after = c.not_after AND r.dns_names = c.dns_names AND r.dns_names <> '{}'
	AND (r.signature_algorithm = '' OR (r.signature_algorithm ILIKE '%ECDSA%') = (c.signature_algorithm ILIKE '%ECDSA%'))`

// isKnown and isDescribed tell certificates c and r apart. Only a description
// has neither a fingerprint nor a public key.
const (
	isKnown     = `(c.sha256 IS NOT NULL OR c.public_key IS NOT NULL)`
	isDescribed = `r.sha256 IS NULL AND r.public_key IS NULL`
)

// SaveReported returns the certificate that a platform means. That is the real
// one if exactly one fits, and a description of it otherwise.
func SaveReported(ctx context.Context, tx pgx.Tx, deployment uuid.UUID, r Reported) (uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		SELECT c.id FROM certificates c, (SELECT $1::timestamptz AS not_after, $2::text[] AS dns_names, $3::text AS signature_algorithm) r
		WHERE `+isKnown+` AND `+sameCertificate+` LIMIT 2`, r.NotAfter, r.DNSNames, r.SignatureAlgorithm)
	if err != nil {
		return uuid.Nil, err
	}
	fits, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return uuid.Nil, err
	}
	if len(fits) == 1 {
		return fits[0], nil
	}
	family := r.KeyType
	if family == "" {
		family = r.SignatureAlgorithm
	}
	var id uuid.UUID
	// The next certificate at a place belongs to whoever owned the last one.
	err = tx.QueryRow(ctx, `
		INSERT INTO certificates (reported_key, name, dns_names, name_key, subject, issuer, serial, not_before, not_after,
		                          key_type, signature_algorithm, pem, owner_team_id)
		VALUES ($1, $2, $3, 'reported|' || $4 || '|' || array_to_string($3::text[], ','), '', $5, '', $6, $7, $8, $9, '',
			(SELECT o.owner_team_id FROM sightings s JOIN certificates o ON o.id = s.certificate_id
			 WHERE s.deployment_id = $10 AND s.current AND o.owner_team_id IS NOT NULL ORDER BY s.last_seen DESC, o.id LIMIT 1))
		ON CONFLICT (reported_key) DO UPDATE SET name = EXCLUDED.name, dns_names = EXCLUDED.dns_names, name_key = EXCLUDED.name_key,
			issuer = EXCLUDED.issuer, not_before = EXCLUDED.not_before, not_after = EXCLUDED.not_after,
			key_type = EXCLUDED.key_type, signature_algorithm = EXCLUDED.signature_algorithm
		RETURNING id`,
		r.Key, r.Name, r.DNSNames, family, r.Issuer, r.NotBefore, r.NotAfter, r.KeyType, r.SignatureAlgorithm, deployment).Scan(&id)
	return id, err
}

// RemoveUnreported deletes descriptions that no platform or log gives any more.
func RemoveUnreported(ctx context.Context, q Querier) error {
	_, err := q.Exec(ctx, `DELETE FROM certificates c WHERE sha256 IS NULL
		AND NOT EXISTS (SELECT 1 FROM sightings WHERE certificate_id = c.id AND current)`)
	return err
}

// replaceReported puts a certificate that was just added in the place of its
// descriptions, unless they could as well mean another one.
func replaceReported(ctx context.Context, q Querier, id uuid.UUID, c *certs.Certificate) error {
	const described = `
		SELECT r.id, r.owner_team_id FROM certificates r, certificates c
		WHERE c.id = $1 AND ` + isDescribed + ` AND r.not_after = $2 AND ` + sameCertificate + `
			AND NOT EXISTS (SELECT 1 FROM certificates c WHERE c.id <> $1 AND ` + isKnown + ` AND ` + sameCertificate + `)`
	_, err := q.Exec(ctx, `
		WITH described AS (`+described+`), moved AS (
			INSERT INTO sightings (certificate_id, source, integration_id, deployment_id, first_seen, last_seen, current)
			SELECT $1, s.source, s.integration_id, s.deployment_id, s.first_seen, s.last_seen, s.current
			FROM sightings s JOIN described d ON d.id = s.certificate_id
			ON CONFLICT ON CONSTRAINT sightings_once DO NOTHING)
		UPDATE certificates SET owner_team_id = (SELECT owner_team_id FROM described WHERE owner_team_id IS NOT NULL ORDER BY id LIMIT 1)
		WHERE id = $1 AND owner_team_id IS NULL`, id, c.NotAfter)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `DELETE FROM certificates WHERE id IN (SELECT id FROM (`+described+`) d)`, id, c.NotAfter)
	return err
}
