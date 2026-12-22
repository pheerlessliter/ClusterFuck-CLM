package worker

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

// syncLogs reads what is new in the logs for each domain. If the system gets too
// busy, it returns a Busy, and the next sync goes on with the domains that are left.
func (w *Worker) syncLogs(ctx context.Context, id uuid.UUID, watcher integrations.LogWatcher) (skipped int, err error) {
	left, err := w.watch(ctx, id, watcher.Watched())
	if err != nil {
		return 0, err
	}
	var last error
	var busy *integrations.Busy
	for i, domain := range left {
		n, err := w.readLogs(ctx, id, domain, watcher)
		skipped += n
		if errors.As(err, &busy) {
			busy = &integrations.Busy{For: busy.For, Reason: fmt.Sprintf("%s This goes on by itself. Domains left in this round: %d of %d.",
				busy.Reason, len(left)-i, len(watcher.Watched()))}
			break
		}
		if ctx.Err() != nil {
			return skipped, ctx.Err()
		}
		problem := ""
		if err != nil {
			problem = err.Error()
		}
		// One domain that fails must not keep the others from their next round.
		if _, err := w.Store.Exec(ctx, `UPDATE log_watches SET waiting = false, problem = $3 WHERE integration_id = $1 AND domain = $2`, id, domain, problem); err != nil {
			return skipped, err
		}
		if err == nil {
			continue
		}
		// The same answer twice, such as a rejected key, is not about the domain.
		if len(watcher.Watched()) == 1 || last != nil && last.Error() == err.Error() {
			return skipped, err
		}
		last = err
	}
	// Those that failed in an earlier sync of the same round count too.
	rows, err := w.Store.Query(ctx, `SELECT domain || ' could not be read: ' || problem || '.' FROM log_watches
		WHERE integration_id = $1 AND problem <> '' ORDER BY domain`, id)
	if err != nil {
		return skipped, err
	}
	problems, err := pgx.CollectRows(rows, pgx.RowTo[string])
	switch {
	case err != nil:
		return skipped, err
	case busy != nil:
		busy.Reason = strings.Join(append(problems, busy.Reason), " ")
		return skipped, busy
	case len(problems) > 0:
		return skipped, &integrations.Incomplete{Reason: strings.Join(problems, " ")}
	}
	return skipped, nil
}

// watch brings the list of domains up to date and returns those to read now. It
// starts a new round once the last one is done.
func (w *Worker) watch(ctx context.Context, id uuid.UUID, domains []string) (left []string, err error) {
	err = pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM log_watches WHERE integration_id = $1 AND NOT domain = ANY($2)`, id, domains)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			if err := store.ForgetLogged(ctx, tx, id, domains); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO log_watches (integration_id, domain) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, id, domains); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE log_watches SET waiting = true WHERE integration_id = $1
			AND NOT EXISTS (SELECT 1 FROM log_watches WHERE integration_id = $1 AND waiting)`, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT domain FROM log_watches WHERE integration_id = $1 AND waiting ORDER BY domain`, id)
		if err != nil {
			return err
		}
		left, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return left, err
}

// readLogs saves the position after each answer, so it never starts over.
func (w *Worker) readLogs(ctx context.Context, id uuid.UUID, domain string, watcher integrations.LogWatcher) (skipped int, err error) {
	var position string
	if err := w.Store.QueryRow(ctx, `SELECT position FROM log_watches WHERE integration_id = $1 AND domain = $2`, id, domain).Scan(&position); err != nil {
		return 0, err
	}
	for {
		page, err := watcher.Logged(ctx, domain, position)
		if err != nil {
			return skipped, err
		}
		for _, l := range page.Found {
			if l.X509 == nil {
				skipped++
				continue
			}
			if err := pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error { return saveLogged(ctx, tx, id, l) }); err != nil {
				return skipped, err
			}
		}
		if page.More && page.Next == position {
			return skipped, errors.New("the answers do not get any further")
		}
		position = page.Next
		if _, err := w.Store.Exec(ctx, `UPDATE log_watches SET position = $3 WHERE integration_id = $1 AND domain = $2`, id, domain, position); err != nil || !page.More {
			return skipped, err
		}
	}
}

func saveLogged(ctx context.Context, tx pgx.Tx, id uuid.UUID, l integrations.Logged) (err error) {
	c := certs.FromX509(l.X509)
	var certID uuid.UUID
	if l.Precertificate {
		certID, err = store.SavePrecertificate(ctx, tx, c)
	} else {
		certID, _, err = store.SaveCertificate(ctx, tx, c)
	}
	if err != nil {
		return err
	}
	if l.RevokedAt != nil {
		if _, err := tx.Exec(ctx, `UPDATE certificates SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, certID, *l.RevokedAt); err != nil {
			return err
		}
	}
	return store.SaveLogged(ctx, tx, certID, id)
}
