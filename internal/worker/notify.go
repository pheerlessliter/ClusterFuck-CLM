package worker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

const alertEvery = 5 * time.Minute

// maxAlerts keeps one message readable. The rest are counted.
const maxAlerts = 15

// urgentStage is the first stage that cannot wait: a week or less.
const urgentStage = 3

type finding struct {
	Key, Kind     string
	ID            uuid.UUID
	Title, Detail string
	EndsAt        *time.Time
	Revoked       bool
	Stage         int
}

// notify sends one message with everything that is new, got worse, or was
// fixed since the last one. It says nothing if nothing changed.
func (w *Worker) notify(ctx context.Context, id uuid.UUID, to integrations.Notifier) error {
	rows, err := w.Store.Query(ctx, `SELECT key, kind, id, title, detail, ends_at, revoked, stage
		FROM (SELECT * FROM alerts UNION ALL SELECT * FROM scanner_alerts) a WHERE id <> $1 ORDER BY stage DESC, ends_at NULLS LAST, title`, id)
	if err != nil {
		return err
	}
	findings, err := pgx.CollectRows(rows, pgx.RowToStructByPos[finding])
	if err != nil {
		return err
	}
	sent, titles := map[string]int{}, map[string]string{}
	rows, err = w.Store.Query(ctx, `SELECT key, stage, title FROM alert_deliveries WHERE integration_id = $1 ORDER BY title`, id)
	if err != nil {
		return err
	}
	var key, title string
	var stage int
	var order []string
	if _, err := pgx.ForEachRow(rows, []any{&key, &stage, &title}, func() error {
		sent[key], titles[key] = stage, title
		order = append(order, key)
		return nil
	}); err != nil {
		return err
	}
	var first bool
	if err := w.Store.QueryRow(ctx, `SELECT last_success_at IS NULL FROM integrations WHERE id = $1`, id).Scan(&first); err != nil {
		return err
	}

	now := time.Now()
	m := integrations.Message{URL: w.PublicURL, Alerts: []integrations.Alert{}, Fixed: []string{}}
	open, named := map[string]bool{}, map[string]bool{}
	for _, f := range findings {
		open[f.Key], named[f.Title] = true, true
		if f.Stage <= sent[f.Key] {
			continue
		}
		if len(m.Alerts) == maxAlerts {
			m.More++
			continue
		}
		m.Alerts = append(m.Alerts, integrations.Alert{Title: f.Title, Detail: f.describe(now), URL: w.link(f), Urgent: f.Stage >= urgentStage})
	}
	for _, key := range order {
		switch {
		case open[key] || named[titles[key]]: // it can have another problem left
		case strings.HasPrefix(key, "override:"): // was news, not a problem
		case len(m.Fixed) == maxAlerts:
			m.MoreFixed++
		default:
			m.Fixed = append(m.Fixed, titles[key])
		}
	}
	count := len(m.Alerts) + m.More
	switch {
	case count == 1:
		m.Title = "1 thing needs attention"
	case count > 1:
		m.Title = fmt.Sprintf("%d things need attention", count)
	case first:
		m.Title = "Nothing needs attention"
	case len(m.Fixed) > 0:
		m.Title = "Fixed"
	}
	if first {
		m.Title = "Alerts are connected. " + m.Title
	}
	if m.Title != "" {
		if err := to.Notify(ctx, m); err != nil {
			return err
		}
	}
	// If this fails, the same message is sent again, which beats losing it.
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		keys := []string{}
		for _, f := range findings {
			keys = append(keys, f.Key)
			if _, err := tx.Exec(ctx, `
				INSERT INTO alert_deliveries AS old (integration_id, key, stage, title) VALUES ($1, $2, $3, $4)
				ON CONFLICT (integration_id, key) DO UPDATE SET stage = EXCLUDED.stage, title = EXCLUDED.title, sent_at = now()
				WHERE old.stage <> EXCLUDED.stage`, id, f.Key, f.Stage, f.Title); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM alert_deliveries WHERE integration_id = $1 AND NOT key = ANY($2)`, id, keys)
		return err
	})
}

func (f finding) describe(now time.Time) string {
	what := map[string]string{"certificate": "The certificate", "deployment": "The certificate", "domain": "The domain validation", "request": "The certificate"}[f.Kind]
	switch {
	case f.Revoked:
		return what + " was revoked but is still in use. " + f.Detail
	case f.EndsAt == nil:
		return f.Detail
	}
	return what + " " + ends(f.EndsAt.Sub(now)) + ". " + f.Detail
}

func ends(in time.Duration) string {
	days := int(in.Abs().Hours() / 24)
	switch {
	case in <= 0 && days == 0:
		return "ended today"
	case in <= 0 && days == 1:
		return "ended yesterday"
	case in <= 0:
		return fmt.Sprintf("ended %d days ago", days)
	case days == 0:
		return fmt.Sprintf("ends in %d hours", int(in.Hours()))
	case days == 1:
		return "ends in 1 day"
	}
	return fmt.Sprintf("ends in %d days", days)
}

// link is empty if the server does not know its own address.
func (w *Worker) link(f finding) string {
	if w.PublicURL == "" {
		return ""
	}
	path := map[string]string{
		"certificate": "/certificates/" + f.ID.String(), "request": "/certificates/" + f.ID.String(), "override": "/certificates/" + f.ID.String(), "deployment": "/locations/platforms?problem=1",
		"replacement": "/replacements/" + f.ID.String(), "location": "/locations", "domain": "/domains", "integration": "/integrations", "scanner": "/scanners",
	}[f.Kind]
	return strings.TrimSuffix(w.PublicURL, "/") + path
}
