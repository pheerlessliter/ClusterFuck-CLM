package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
)

// A precertificate and its certificate share these, but not the fingerprint.
const sameIssuance = `serial = $1 AND not_after = $2 AND COALESCE(public_key, $3) = $3`

// lockIssuance keeps a precertificate and its certificate from being added at
// the same moment, as two.
func lockIssuance(ctx context.Context, q Querier, c *certs.Certificate) error {
	_, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 724311))`, c.Serial+"/"+c.PublicKey)
	return err
}

// SavePrecertificate returns the certificate that a precertificate stands for,
// adding what is known about it if it is new.
func SavePrecertificate(ctx context.Context, tx pgx.Tx, c *certs.Certificate) (id uuid.UUID, err error) {
	if err := lockIssuance(ctx, tx, c); err != nil {
		return uuid.Nil, err
	}
	err = tx.QueryRow(ctx, `SELECT id FROM certificates WHERE `+sameIssuance+` ORDER BY sha256 IS NULL, id LIMIT 1`, c.Serial, c.NotAfter, c.PublicKey).Scan(&id)
	if !errors.Is(err, pgx.ErrNoRows) {
		return id, err
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO certificates (reported_key, name, dns_names, name_key, subject, issuer, serial,
		                          not_before, not_after, key_type, signature_algorithm, pem, public_key,
		                          issuer_hash, authority_key, ca_url)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, '', $12, $13, $14, $15) RETURNING id`,
		"log/"+c.SHA256, c.Name, c.DNSNames, c.NameKey, c.Subject, c.Issuer, c.Serial,
		c.NotBefore, c.NotAfter, c.KeyType, c.SignatureAlgorithm, c.PublicKey,
		c.IssuerHash, c.AuthorityKey, c.CAURL).Scan(&id)
	if err != nil {
		return id, err
	}
	return id, replaceReported(ctx, tx, id, c)
}

// completePrecertificate turns what was known from a precertificate into the
// certificate itself. It returns pgx.ErrNoRows if there is nothing to complete.
func completePrecertificate(ctx context.Context, q Querier, c *certs.Certificate) (id uuid.UUID, err error) {
	err = q.QueryRow(ctx, `
		UPDATE certificates SET sha256 = $4, reported_key = NULL, pem = $5, name_key = $6, issuer = $7,
			issuer_hash = $8, authority_key = $9, ca_url = $10, ca_sha256 = NULL
		WHERE id = (SELECT id FROM certificates WHERE `+sameIssuance+` AND sha256 IS NULL AND public_key IS NOT NULL ORDER BY id LIMIT 1)
			AND NOT EXISTS (SELECT 1 FROM certificates WHERE sha256 = $4)
		RETURNING id`, c.Serial, c.NotAfter, c.PublicKey, c.SHA256, c.PEM, c.NameKey, c.Issuer,
		c.IssuerHash, c.AuthorityKey, c.CAURL).Scan(&id)
	return id, err
}

// CompleteLogged is SaveCertificate for a certificate that must not be added.
// It returns pgx.ErrNoRows if not even its precertificate is known.
func CompleteLogged(ctx context.Context, tx pgx.Tx, c *certs.Certificate) (id uuid.UUID, err error) {
	if err := lockIssuance(ctx, tx, c); err != nil {
		return uuid.Nil, err
	}
	return completePrecertificate(ctx, tx, c)
}

// SaveLogged records that a log has a certificate.
func SaveLogged(ctx context.Context, q Querier, certificate, integration uuid.UUID) error {
	_, err := q.Exec(ctx, `
		INSERT INTO sightings (certificate_id, source, integration_id) VALUES ($1, 'log', $2)
		ON CONFLICT ON CONSTRAINT sightings_once DO UPDATE SET last_seen = now()`, certificate, integration)
	return err
}

// ForgetLogged drops what an integration found in the logs for domains other
// than these. Certificates that nothing else knows and nobody owns go too.
func ForgetLogged(ctx context.Context, tx pgx.Tx, integration uuid.UUID, domains []string) error {
	rows, err := tx.Query(ctx, `
		DELETE FROM sightings s USING certificates c
		WHERE s.integration_id = $1 AND s.source = 'log' AND c.id = s.certificate_id AND NOT EXISTS (
			SELECT 1 FROM unnest(c.dns_names || lower(c.name)) n, unnest($2::text[]) d
			WHERE n = d OR right(n, length(d) + 1) = '.' || d)
		RETURNING c.id`, integration, append([]string{}, domains...))
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(ids) == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `
		DELETE FROM certificates c WHERE id = ANY($1) AND (owner_team_id IS NULL OR sha256 IS NULL)
			AND NOT EXISTS (SELECT 1 FROM sightings WHERE certificate_id = c.id)
			AND NOT EXISTS (SELECT 1 FROM managed_certificates WHERE certificate_id = c.id)
			AND NOT EXISTS (SELECT 1 FROM certificate_requests WHERE c.id IN (certificate_id, replaces_id))
			AND NOT EXISTS (SELECT 1 FROM replacement_items WHERE certificate_id = c.id)`, ids)
	return err
}
