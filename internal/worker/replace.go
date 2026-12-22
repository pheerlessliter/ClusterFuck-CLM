package worker

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	// A replacement starts with a few certificates. It speeds up as those work,
	// up to what is polite to ask of a CA at once.
	replaceFirst, replaceAtOnce = 3, 20

	// After this many failures, if most have failed, it waits for a person.
	replaceFailures = 5
)

// advanceReplacements starts the next renewals of each running replacement.
func (w *Worker) advanceReplacements(ctx context.Context) error {
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM replacements WHERE status = 'running' ORDER BY created_at FOR UPDATE SKIP LOCKED`)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := advance(ctx, tx, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func advance(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var good, recentGood, recentBad, busy, open int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE r.status IN ('issued', 'installed')),
			count(*) FILTER (WHERE r.status IN ('issued', 'installed') AND r.finished_at > p.resumed_at),
			count(*) FILTER (WHERE r.status = 'failed' AND r.finished_at > p.resumed_at),
			count(*) FILTER (WHERE r.finished_at IS NULL AND r.status <> 'needs_go_ahead'),
			count(*) FILTER (WHERE r.finished_at IS NULL)
		FROM replacements p JOIN certificate_requests r ON r.replacement_id = p.id WHERE p.id = $1`, id).
		Scan(&good, &recentGood, &recentBad, &busy, &open); err != nil {
		return err
	}
	if recentBad >= replaceFailures && recentBad > recentGood {
		why := fmt.Sprintf("It paused by itself, because %d renewals failed and %d worked.", recentBad, recentGood)
		if _, err := tx.Exec(ctx, `UPDATE replacements SET status = 'paused', detail = $2 WHERE id = $1`, id, why); err != nil {
			return err
		}
		return store.Audit(ctx, tx, Automatic, "replacement.paused", id.String(), map[string]any{"reason": why})
	}
	if _, err := tx.Exec(ctx, `
		WITH started AS (
			INSERT INTO certificate_requests (managed_id, renewal, status, requested_by, requester, replaces_id, installs, deployment_id,
				replacement_id, moves, integration_id, profile, profile_name, fields)
			SELECT m.id, true, 'queued', p.requested_by, p.requester, m.certificate_id, d.id IS NOT NULL, d.id,
				p.id, p.moves, p.integration_id, p.profile, p.profile_name, p.fields
			FROM replacements p JOIN replacement_items i ON i.replacement_id = p.id
				JOIN managed_certificates m ON m.id = i.managed_id AND m.certificate_id = i.certificate_id
				LEFT JOIN deployments d ON d.id = install_target(m.certificate_id)
			WHERE p.id = $1 AND i.request_id IS NULL AND i.skipped = ''
				-- Someone's own renewal goes first.
				AND NOT EXISTS (SELECT 1 FROM certificate_requests r WHERE r.managed_id = m.id AND r.finished_at IS NULL)
			ORDER BY i.position LIMIT $2
			ON CONFLICT DO NOTHING
			RETURNING id, managed_id)
		UPDATE replacement_items i SET request_id = started.id FROM started WHERE i.replacement_id = $1 AND i.managed_id = started.managed_id`,
		id, max(0, min(replaceAtOnce, replaceFirst*(good+1))-busy)); err != nil {
		return err
	}
	if open > 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE replacements SET status = 'finished', finished_at = now() WHERE id = $1
		AND NOT EXISTS (SELECT 1 FROM certificate_requests WHERE replacement_id = $1 AND finished_at IS NULL)
		AND NOT EXISTS (SELECT 1 FROM replacement_progress WHERE replacement_id = $1 AND state = 'pending')`, id)
	return err
}
