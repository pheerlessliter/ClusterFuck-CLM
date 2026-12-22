// Package worker runs background jobs from a queue kept in PostgreSQL.
package worker

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/dnshost"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/secrets"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	KindCheckLocation   = "check_location"
	KindSyncIntegration = "sync_integration"

	maxAttempts = 5
	// Locks are renewed while a job runs, so this only decides how soon a
	// dead process's jobs are picked up.
	lockFor = 2 * time.Minute
	// These are in polls: half a minute and an hour, usually.
	chainsEvery   = 15
	insightsEvery = 1800
)

type Worker struct {
	Store    *store.Store
	Scanner  *scan.Scanner
	Kinds    []integrations.Kind
	Secrets  *secrets.Box
	Resolver dnshost.Resolver
	// PublicURL is the address people use, for links in alerts. It can be empty.
	PublicURL string
	Interval  time.Duration // between checks of one location
	Sync      time.Duration // between syncs of one integration, unless it has its own interval
	Parallel  int
	// PublicRoots are the CAs that browsers trust. Nil means those of the system.
	PublicRoots *x509.CertPool
	// CAReports is the bug tracker to read reports about CAs from. Empty means not to.
	CAReports string
	Poll      time.Duration
}

// Run works until ctx ends, then waits for running jobs to stop.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { w.every(ctx, w.Poll, w.schedule) })
	wg.Go(func() { w.every(ctx, time.Hour, w.cleanUp) })
	wg.Go(func() { w.every(ctx, w.Poll, w.removeRecords) })
	wg.Go(func() { w.every(ctx, chainsEvery*w.Poll, w.completeChains) })
	wg.Go(func() { w.every(ctx, insightsEvery*w.Poll, w.recordInsights) })
	if w.CAReports != "" {
		wg.Go(func() { w.every(ctx, chainsEvery*w.Poll, w.readCAReports) })
	}
	for range w.Parallel {
		wg.Go(func() {
			w.every(ctx, w.Poll, func(ctx context.Context) error {
				for {
					if found, err := w.runNext(ctx); err != nil || !found {
						return err
					}
				}
			})
		})
	}
	wg.Wait()
}

func (w *Worker) every(ctx context.Context, d time.Duration, f func(context.Context) error) {
	for {
		if err := f(ctx); err != nil && ctx.Err() == nil {
			slog.Error("background work failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
	}
}

// schedule queues what is due. Locking the rows rereads next_check_at, so that a
// check that finishes at the same moment is not queued again. Whatever finishes
// a job locks its location or integration first, which keeps the lock order the
// same as here.
func (w *Worker) schedule(ctx context.Context) error {
	_, err := w.Store.Exec(ctx, `
		INSERT INTO jobs (kind, location_id)
		SELECT $1, id FROM (SELECT id FROM locations WHERE next_check_at <= now() FOR NO KEY UPDATE SKIP LOCKED) due
		ON CONFLICT DO NOTHING`, KindCheckLocation)
	if err != nil {
		return err
	}
	_, err = w.Store.Exec(ctx, `
		INSERT INTO jobs (kind, integration_id)
		SELECT $1, id FROM (SELECT id FROM integrations WHERE enabled AND next_sync_at <= now() FOR NO KEY UPDATE SKIP LOCKED) due
		ON CONFLICT DO NOTHING`, KindSyncIntegration)
	if err != nil {
		return err
	}
	if err := w.scheduleRenewals(ctx); err != nil {
		return err
	}
	if err := w.advanceReplacements(ctx); err != nil {
		return err
	}
	_, err = w.Store.Exec(ctx, `
		INSERT INTO jobs (kind, request_id)
		SELECT $1, id FROM (SELECT id FROM certificate_requests WHERE finished_at IS NULL AND status NOT IN ('needs_approval', 'needs_go_ahead') AND next_try_at <= now()
			FOR NO KEY UPDATE SKIP LOCKED) due
		ON CONFLICT DO NOTHING`, KindRequest)
	return err
}

func (w *Worker) cleanUp(ctx context.Context) error {
	_, err := w.Store.Exec(ctx, `DELETE FROM jobs WHERE finished_at < now() - interval '7 days'`)
	if err != nil {
		return err
	}
	// A key is of no use once its certificate has ended.
	_, err = w.Store.Exec(ctx, `UPDATE certificate_requests r SET private_key = NULL FROM certificates c
		WHERE c.id = r.certificate_id AND r.private_key IS NOT NULL AND c.not_after < now() - interval '30 days'`)
	if err != nil {
		return err
	}
	// Addresses in a network change hands, so what a scanner once found is not kept for ever.
	_, err = w.Store.Exec(ctx, `DELETE FROM locations WHERE scanner_id IS NOT NULL AND last_checked_at < now() - interval '90 days'
		AND NOT EXISTS (SELECT 1 FROM sightings WHERE location_id = locations.id AND current)`)
	if err != nil {
		return err
	}
	_, err = w.Store.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
	return err
}

type job struct {
	ID            uuid.UUID
	Kind          string
	LocationID    *uuid.UUID
	IntegrationID *uuid.UUID
	RequestID     *uuid.UUID
	Attempts      int
}

func (w *Worker) runNext(ctx context.Context) (bool, error) {
	rows, err := w.Store.Query(ctx, `
		UPDATE jobs SET status = 'running', attempts = attempts + 1, locked_until = now() + $1::interval
		WHERE id = (
			SELECT id FROM jobs
			WHERE status = 'queued' OR (status = 'running' AND locked_until < now())
			ORDER BY created_at LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		RETURNING id, kind, location_id, integration_id, request_id, attempts`, lockFor)
	if err != nil {
		return false, err
	}
	j, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[job])
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	jobErr := w.runLocked(ctx, j)
	if ctx.Err() != nil {
		// Shutting down: hand the job back at once instead of waiting for
		// its lock to expire.
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := w.Store.Exec(release, `UPDATE jobs SET status = 'queued', attempts = attempts - 1
			WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts)
		return false, err
	}
	if jobErr == nil {
		return true, nil
	}
	slog.Error("job failed", "job", j.ID, "kind", j.Kind, "attempt", j.Attempts, "error", jobErr)
	if j.Attempts < maxAttempts {
		// Stays "running" until the shorter lock ends, then is picked up again.
		_, err = w.Store.Exec(ctx, `UPDATE jobs SET error = $3, locked_until = now() + $4::interval
			WHERE id = $1 AND status = 'running' AND attempts = $2`,
			j.ID, j.Attempts, jobErr.Error(), time.Duration(j.Attempts)*30*time.Second)
		return true, err
	}
	return true, pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		if err := lockTarget(ctx, tx, j); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE jobs SET status = 'failed', error = $3, finished_at = now()
			WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts, jobErr.Error()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE certificate_requests SET next_try_at = now() + $2::interval WHERE id = $1`, j.RequestID, maxWait); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE locations SET next_check_at = now() + $2::interval WHERE id = $1`, j.LocationID, w.Interval); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE integrations SET problem = $3, problem_since = COALESCE(problem_since, now()), last_sync_at = now(),
			next_sync_at = now() + COALESCE(make_interval(mins => sync_minutes), $2::interval) WHERE id = $1`,
			j.IntegrationID, w.Sync, jobErr.Error())
		return err
	})
}

func lockTarget(ctx context.Context, tx pgx.Tx, j job) error {
	if _, err := tx.Exec(ctx, `SELECT FROM locations WHERE id = $1 FOR NO KEY UPDATE`, j.LocationID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT FROM integrations WHERE id = $1 FOR NO KEY UPDATE`, j.IntegrationID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT FROM certificate_requests WHERE id = $1 FOR NO KEY UPDATE`, j.RequestID)
	return err
}

// runLocked runs a job while renewing its lock, and stops it if the lock is lost.
func (w *Worker) runLocked(ctx context.Context, j job) error {
	ctx, cancel := context.WithCancelCause(ctx)
	var renewing sync.WaitGroup
	defer renewing.Wait()
	defer cancel(nil)
	renewing.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(lockFor / 4):
			}
			tag, err := w.Store.Exec(ctx, `UPDATE jobs SET locked_until = now() + $3::interval
				WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts, lockFor)
			if err == nil && tag.RowsAffected() == 0 {
				cancel(errors.New("the job was removed or taken over"))
			}
		}
	})
	switch {
	case j.Kind == KindCheckLocation && j.LocationID != nil:
		return w.checkLocation(ctx, j)
	case j.Kind == KindSyncIntegration && j.IntegrationID != nil:
		return w.syncIntegration(ctx, j)
	case j.Kind == KindRequest && j.RequestID != nil:
		return w.certificateRequest(ctx, j)
	}
	return errors.New("unknown job kind " + j.Kind)
}

func (w *Worker) checkLocation(ctx context.Context, j job) error {
	id := *j.LocationID
	var host string
	var port int
	err := w.Store.QueryRow(ctx, `SELECT host, port FROM locations WHERE id = $1`, id).Scan(&host, &port)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // removed while waiting, along with this job
	}
	if err != nil {
		return err
	}

	res := w.Scanner.Check(ctx, host, port)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		if err := lockTarget(ctx, tx, j); err != nil {
			return err
		}
		// Finish the job before saving anything. If another worker has taken it over, or the
		// location is gone, this result is out of date and is dropped.
		tag, err := tx.Exec(ctx, `UPDATE jobs SET status = 'succeeded', error = NULL, finished_at = now()
			WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		var seen []uuid.UUID
		for _, c := range res.Certificates {
			certID, _, err := store.SaveCertificate(ctx, tx, certs.FromX509(c))
			if err != nil {
				return err
			}
			if err := store.SaveSighting(ctx, tx, certID, "scan", &id); err != nil {
				return err
			}
			seen = append(seen, certID)
		}
		if err := store.SaveCAs(ctx, tx, res.CAs); err != nil {
			return err
		}
		// A failed connection says nothing about what is installed there.
		if res.Complete && len(seen) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE sightings SET current = false
				WHERE location_id = $1 AND current AND NOT certificate_id = ANY($2)`, id, seen); err != nil {
				return err
			}
		}
		// A little jitter keeps a large import from being rechecked in one burst.
		next := w.Interval + time.Duration(rand.Float64()*0.1*float64(w.Interval))
		_, err = tx.Exec(ctx, `UPDATE locations SET last_checked_at = now(), problem = NULLIF($2, ''),
			problem_since = CASE WHEN $2 <> '' THEN COALESCE(problem_since, now()) END, unreachable = $4,
			next_check_at = now() + $3::interval WHERE id = $1`, id, res.Problem, next, len(res.Certificates) == 0)
		return err
	})
}
