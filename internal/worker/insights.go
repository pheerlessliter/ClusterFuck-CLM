package worker

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/caprogram"
)

const (
	readIncidents  = 24 * time.Hour
	retryIncidents = time.Hour
)

// recordInsights keeps today's numbers. The last look of a day is what stays.
func (w *Worker) recordInsights(ctx context.Context) error {
	_, err := w.Store.Exec(ctx, `
		INSERT INTO insight_days (day, critical, warning, unknown, healthy, clm, platform, manual)
		SELECT (now() AT TIME ZONE 'UTC')::date, n.* FROM (SELECT count(*) FILTER (WHERE health = 'critical'), count(*) FILTER (WHERE health = 'warning'),
			count(*) FILTER (WHERE health = 'unknown'), count(*) FILTER (WHERE health = 'healthy'),
			count(*) FILTER (WHERE rotation = 'clm'), count(*) FILTER (WHERE rotation = 'platform'), count(*) FILTER (WHERE rotation = 'manual')
			FROM insight_health HAVING count(*) > 0) n
		ON CONFLICT (day) DO UPDATE SET critical = EXCLUDED.critical, warning = EXCLUDED.warning, unknown = EXCLUDED.unknown,
			healthy = EXCLUDED.healthy, clm = EXCLUDED.clm, platform = EXCLUDED.platform, manual = EXCLUDED.manual`)
	return err
}

// readCAReports replaces all incidents once a day.
func (w *Worker) readCAReports(ctx context.Context) error {
	// Taking the turn first keeps a second server from asking too.
	tag, err := w.Store.Exec(ctx, `UPDATE ca_incident_reads SET next_read_at = now() + $1::interval WHERE next_read_at <= now()`, retryIncidents)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	ask, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	found, err := caprogram.Read(ask, http.DefaultClient, w.CAReports)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		slog.Warn("CA reports not read", "error", err)
		_, err := w.Store.Exec(ctx, `UPDATE ca_incident_reads SET problem = $1`, err.Error())
		return err
	}
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM ca_incidents`); err != nil {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"ca_incidents"},
			[]string{"bug", "ca", "title", "severity", "topics", "late", "opened_at", "closed_at", "changed_at"},
			pgx.CopyFromSlice(len(found), func(i int) ([]any, error) {
				x := found[i]
				return []any{x.Bug, x.CA, x.Title, string(x.Severity), x.Topics, x.Late, x.OpenedAt, x.ClosedAt, x.ChangedAt}, nil
			})); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE ca_incident_reads SET problem = '', last_success_at = now(), next_read_at = now() + $1::interval`, readIncidents)
		return err
	})
}
