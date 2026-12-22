package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

// retrySync is how long to wait after a failed sync, if that is sooner than
// the normal interval.
const retrySync = 10 * time.Minute

func (w *Worker) syncIntegration(ctx context.Context, j job) error {
	skipped, syncErr := w.sync(ctx, *j.IntegrationID)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	// A failed sync is a finding to show, not a job to repeat straight away:
	// a rejected key will not fix itself.
	status, problem, next := "succeeded", "", w.Sync
	switch {
	case syncErr != nil:
		slog.Warn("sync failed", "integration", *j.IntegrationID, "error", syncErr)
		status, problem, next = "failed", syncErr.Error(), min(w.Sync, retrySync)
	case skipped > 0:
		problem = fmt.Sprintf("%d certificates could not be read and were left out", skipped)
	}
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE jobs SET status = $3, error = NULLIF($4, ''), finished_at = now()
			WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts, status, problem)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE integrations SET last_sync_at = now(), problem = NULLIF($2, ''),
				last_success_at = CASE WHEN $3 THEN now() ELSE last_success_at END, 
				-- Due already means it was edited during this sync, so it runs again.
				next_sync_at = CASE WHEN next_sync_at BETWEEN (SELECT created_at FROM jobs WHERE id = $5) AND now()
					THEN next_sync_at ELSE now() + $4::interval END
			WHERE id = $1`, *j.IntegrationID, problem, syncErr == nil, next, j.ID)
		return err
	})
}

func (w *Worker) sync(ctx context.Context, id uuid.UUID) (skipped int, err error) {
	connection, err := w.connect(ctx, id)
	if err != nil {
		return 0, err
	}
	// One part failing should not hide what the other can still report.
	var certErr, domainErr error
	if lister, ok := connection.(integrations.CertificateLister); ok {
		skipped, certErr = w.syncCertificates(ctx, id, lister)
	}
	if lister, ok := connection.(integrations.DomainLister); ok {
		domainErr = w.syncDomains(ctx, id, lister)
	}
	// The same cause, such as a rejected key, usually stops both.
	if certErr != nil && domainErr != nil && certErr.Error() == domainErr.Error() {
		return skipped, certErr
	}
	if certErr != nil {
		certErr = fmt.Errorf("certificates: %w", certErr)
	}
	if domainErr != nil {
		domainErr = fmt.Errorf("domains: %w", domainErr)
	}
	return skipped, errors.Join(certErr, domainErr)
}

func (w *Worker) connect(ctx context.Context, id uuid.UUID) (any, error) {
	var kindID string
	var settings map[string]string
	var sealed []byte
	if err := w.Store.QueryRow(ctx, `SELECT kind, settings, secrets FROM integrations WHERE id = $1`, id).Scan(&kindID, &settings, &sealed); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(w.Kinds, func(k integrations.Kind) bool { return k.ID == kindID })
	if i < 0 {
		return nil, fmt.Errorf("this version does not support %q", kindID)
	}
	if w.Secrets == nil {
		return nil, errors.New("CLM_MASTER_KEY_FILE is not set, so stored credentials cannot be read")
	}
	plain, err := w.Secrets.Open(sealed, id.String())
	if err != nil {
		return nil, err
	}
	// Adds the secrets to the other settings.
	if err := json.Unmarshal(plain, &settings); err != nil {
		return nil, err
	}
	return w.Kinds[i].Connect(settings)
}

func (w *Worker) syncCertificates(ctx context.Context, id uuid.UUID, lister integrations.CertificateLister) (int, error) {
	rows, err := w.Store.Query(ctx, `SELECT s.external_id, c.revoked_at IS NOT NULL
		FROM sightings s JOIN certificates c ON c.id = s.certificate_id WHERE s.integration_id = $1`, id)
	if err != nil {
		return 0, err
	}
	known := map[string]integrations.Known{}
	var externalID string
	var revoked bool
	if _, err := pgx.ForEachRow(rows, []any{&externalID, &revoked}, func() error {
		known[externalID] = integrations.Known{Revoked: revoked}
		return nil
	}); err != nil {
		return 0, err
	}

	// Each certificate is saved as it arrives, so an interrupted first sync
	// carries on where it stopped.
	return lister.Certificates(ctx, known, func(c integrations.Certificate) error {
		if c.X509 == nil {
			_, err := w.Store.Exec(ctx, `UPDATE sightings SET last_seen = now() WHERE integration_id = $1 AND external_id = $2`, id, c.ExternalID)
			return err
		}
		return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
			certID, _, err := store.SaveCertificate(ctx, tx, certs.FromX509(c.X509))
			if err != nil {
				return err
			}
			if c.RevokedAt != nil {
				if _, err := tx.Exec(ctx, `UPDATE certificates SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, certID, *c.RevokedAt); err != nil {
					return err
				}
			}
			_, err = tx.Exec(ctx, `
				INSERT INTO sightings (certificate_id, source, integration_id, external_id) VALUES ($1, 'integration', $2, $3)
				ON CONFLICT ON CONSTRAINT sightings_once DO UPDATE SET last_seen = now(), external_id = EXCLUDED.external_id`,
				certID, id, c.ExternalID)
			return err
		})
	})
}

func (w *Worker) syncDomains(ctx context.Context, id uuid.UUID, lister integrations.DomainLister) error {
	domains, err := lister.Domains(ctx)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		ids := []string{}
		for _, d := range domains {
			ids = append(ids, d.ExternalID)
			if _, err := tx.Exec(ctx, `
				INSERT INTO domain_validations (integration_id, external_id, domain, validated, valid_until, method)
				VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (integration_id, external_id) DO UPDATE SET domain = EXCLUDED.domain, validated = EXCLUDED.validated,
					valid_until = EXCLUDED.valid_until, method = EXCLUDED.method, last_seen = now()`,
				id, d.ExternalID, d.Name, d.Validated, d.ValidUntil, d.Method); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM domain_validations WHERE integration_id = $1 AND NOT external_id = ANY($2)`, id, ids)
		return err
	})
}
