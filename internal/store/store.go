// Package store owns the database connection, schema and the writes that more
// than one part of the application makes.
package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Store struct{ *pgxpool.Pool }

// Querier is satisfied by both the pool and a transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Open connects, waiting briefly for a database that is still starting, and
// brings the schema up to date.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("database settings: %w", err)
	}
	for attempt := 0; ; attempt++ {
		if err = pool.Ping(ctx); err == nil {
			break
		}
		if attempt == 30 || ctx.Err() != nil {
			pool.Close()
			return nil, fmt.Errorf("connect to database: %w", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	s := &Store{pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// migrate applies each migration once. The lock stops two containers that
// start together from applying the same one.
func (s *Store) migrate(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(724310)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		files, err := fs.Glob(migrations, "migrations/*.sql")
		if err != nil {
			return err
		}
		for _, name := range files {
			tag, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1) ON CONFLICT DO NOTHING`, name)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			sql, err := migrations.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
		}
		return nil
	})
}

// Audit records an event. Pass the transaction that makes the change, so that
// neither can be saved without the other.
func Audit(ctx context.Context, q Querier, actor, action, target string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	_, err := q.Exec(ctx, `INSERT INTO audit_events (actor, action, target, detail) VALUES ($1, $2, $3, $4)`,
		actor, action, target, detail)
	return err
}

// SaveCertificate returns the certificate's id, adding it if it is new.
func SaveCertificate(ctx context.Context, q Querier, c *certs.Certificate) (id uuid.UUID, added bool, err error) {
	if err := lockIssuance(ctx, q, c); err != nil {
		return uuid.Nil, false, err
	}
	if id, err = completePrecertificate(ctx, q, c); !errors.Is(err, pgx.ErrNoRows) {
		return id, false, err
	}
	// The update also makes the existing row visible to RETURNING; xmax is
	// zero only for a freshly inserted row.
	err = q.QueryRow(ctx, `
		INSERT INTO certificates (sha256, name, dns_names, name_key, subject, issuer, serial,
		                          not_before, not_after, key_type, signature_algorithm, pem, public_key,
		                          issuer_hash, authority_key, ca_url, self_signed)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT (sha256) DO UPDATE SET public_key = EXCLUDED.public_key
		RETURNING id, xmax = 0`,
		c.SHA256, c.Name, c.DNSNames, c.NameKey, c.Subject, c.Issuer, c.Serial,
		c.NotBefore, c.NotAfter, c.KeyType, c.SignatureAlgorithm, c.PEM, c.PublicKey,
		c.IssuerHash, c.AuthorityKey, c.CAURL, c.SelfSigned).Scan(&id, &added)
	if err == nil && added {
		err = replaceReported(ctx, q, id, c)
	}
	return id, added, err
}

// SaveSighting records that a source has seen a certificate now.
func SaveSighting(ctx context.Context, q Querier, certificate uuid.UUID, source string, location *uuid.UUID) error {
	_, err := q.Exec(ctx, `
		INSERT INTO sightings (certificate_id, source, location_id) VALUES ($1, $2, $3)
		ON CONFLICT ON CONSTRAINT sightings_once
		DO UPDATE SET last_seen = now(), current = true`, certificate, source, location)
	return err
}
