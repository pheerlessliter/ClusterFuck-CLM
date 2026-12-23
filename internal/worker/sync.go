package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/dnshost"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/secrets"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

// retrySync is how long to wait after a failed sync, if that is sooner than
// the normal interval.
const retrySync = 10 * time.Minute

func (w *Worker) syncIntegration(ctx context.Context, j job) error {
	skipped, gaps, every, soonest, syncErr := w.sync(ctx, *j.IntegrationID)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	// A failed sync is a finding to show, not a job to repeat straight away:
	// a rejected key will not fix itself.
	status, problem := "succeeded", ""
	switch {
	case syncErr != nil:
		slog.Warn("sync failed", "integration", *j.IntegrationID, "error", syncErr)
		retry := retrySync
		status, problem, soonest = "failed", syncErr.Error(), &retry
	case len(gaps) > 0:
		// The rest is up to date, and trying again sooner would not help.
		slog.Warn("sync has gaps", "integration", *j.IntegrationID, "error", gaps)
		problem = strings.Join(gaps, " ")
	case skipped > 0:
		problem = fmt.Sprintf("%d certificates could not be read and were left out", skipped)
	}
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		if err := lockTarget(ctx, tx, j); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE jobs SET status = $3, error = NULLIF($4, ''), finished_at = now()
			WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts, status, problem)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE integrations SET last_sync_at = now(), problem = NULLIF($2, ''),
				problem_since = CASE WHEN $2 <> '' THEN COALESCE(problem_since, now()) END,
				last_success_at = CASE WHEN $3 THEN now() ELSE last_success_at END,
				-- Due already means it was edited during this sync, so it runs again.
				next_sync_at = CASE WHEN next_sync_at BETWEEN (SELECT created_at FROM jobs WHERE id = $5) AND now()
					THEN next_sync_at ELSE now() + LEAST(COALESCE(make_interval(mins => sync_minutes), $4::interval), $6::interval) END
			WHERE id = $1`, *j.IntegrationID, problem, syncErr == nil && len(gaps) == 0, every, j.ID, soonest)
		return err
	})
}

// sync also returns the time until the next one, for an integration that has no
// interval of its own, and maybe the longest time until then whatever the interval.
func (w *Worker) sync(ctx context.Context, id uuid.UUID) (skipped int, gaps []string, every time.Duration, soonest *time.Duration, err error) {
	connection, every, err := w.connect(ctx, id)
	if err != nil {
		return 0, nil, w.Sync, nil, err
	}
	if to, ok := connection.(integrations.Notifier); ok {
		return 0, nil, every, nil, w.notify(ctx, id, to)
	}
	// One part failing should not hide what the others can still report.
	var errs []error
	failed := func(part string, err error) {
		var gap *integrations.Incomplete
		if errors.As(err, &gap) {
			if !slices.Contains(gaps, gap.Reason) {
				gaps = append(gaps, gap.Reason)
			}
			return
		}
		// The same cause, such as a rejected key, usually stops them all.
		if err != nil && !slices.ContainsFunc(errs, func(e error) bool { return errors.Unwrap(e).Error() == err.Error() }) {
			errs = append(errs, fmt.Errorf("%s: %w", part, err))
		}
	}
	if lister, ok := connection.(integrations.CertificateLister); ok {
		n, err := w.syncCertificates(ctx, id, lister)
		skipped += n
		failed("certificates", err)
	}
	if lister, ok := connection.(integrations.DeploymentLister); ok {
		n, err := w.syncDeployments(ctx, id, lister)
		skipped += n
		failed("deployments", err)
	}
	if lister, ok := connection.(integrations.DomainLister); ok {
		failed("domains", w.syncDomains(ctx, id, lister))
	}
	if lister, ok := connection.(integrations.ZoneLister); ok {
		failed("DNS zones", w.syncZones(ctx, id, lister))
	}
	if watcher, ok := connection.(integrations.LogWatcher); ok {
		n, err := w.syncLogs(ctx, id, watcher)
		skipped += n
		var busy *integrations.Busy
		if errors.As(err, &busy) {
			wait := max(busy.For, time.Minute)
			soonest = &wait
			err = &integrations.Incomplete{Reason: busy.Reason}
		}
		failed("logs", err)
	}
	if c, ok := connection.(integrations.Checker); ok {
		failed("connection", c.Check(ctx))
	}
	return skipped, gaps, every, soonest, errors.Join(errs...)
}

func (w *Worker) connect(ctx context.Context, id uuid.UUID) (connection any, every time.Duration, err error) {
	connection, kind, err := Connect(ctx, w.Store, w.Kinds, w.Secrets, id)
	return connection, DefaultSync(kind, w.Sync), err
}

// DefaultSync is the time between syncs of an integration that has no interval
// of its own. The setting of the server is for those that bring something in.
func DefaultSync(kind integrations.Kind, setting time.Duration) time.Duration {
	if kind.Alerts {
		return min(setting, alertEvery)
	}
	return max(setting, kind.Rare)
}

// Connect makes a client for an integration from its stored settings.
func Connect(ctx context.Context, q store.Querier, kinds []integrations.Kind, box *secrets.Box, id uuid.UUID) (connection any, kind integrations.Kind, err error) {
	var kindID string
	var settings map[string]string
	var sealed []byte
	if err := q.QueryRow(ctx, `SELECT kind, settings, secrets FROM integrations WHERE id = $1`, id).Scan(&kindID, &settings, &sealed); err != nil {
		return nil, kind, err
	}
	i := slices.IndexFunc(kinds, func(k integrations.Kind) bool { return k.ID == kindID })
	if i < 0 {
		return nil, kind, fmt.Errorf("this version does not support %q", kindID)
	}
	kind = kinds[i]
	if box == nil {
		return nil, kind, errors.New("CLM_MASTER_KEY_FILE is not set, so stored credentials cannot be read")
	}
	plain, err := box.Open(sealed, id.String())
	if err != nil {
		return nil, kind, err
	}
	// Adds the secrets to the other settings.
	if err := json.Unmarshal(plain, &settings); err != nil {
		return nil, kind, err
	}
	connection, err = kind.Connect(settings)
	return connection, kind, err
}

// ErrNotInstalling means that an admin has not let certificates be installed.
var ErrNotInstalling = errors.New("installing certificates is turned off for this integration")

// ErrNotWriting means that an admin has not let DNS records be written.
var ErrNotWriting = errors.New("writing validation records is turned off for this integration")

// ErrNotIssuing means that an admin has not let people request certificates.
var ErrNotIssuing = errors.New("requesting certificates is turned off for this integration")

// Issuer is Connect for requesting certificates.
func Issuer(ctx context.Context, q store.Querier, kinds []integrations.Kind, box *secrets.Box, id uuid.UUID) (integrations.Issuer, error) {
	return connectAs[integrations.Issuer](ctx, q, kinds, box, id, ErrNotIssuing)
}

// connectAs is Connect for something that an admin has to turn on.
func connectAs[T any](ctx context.Context, q store.Querier, kinds []integrations.Kind, box *secrets.Box, id uuid.UUID, off error) (out T, err error) {
	var enabled bool
	if err := q.QueryRow(ctx, `SELECT enabled FROM integrations WHERE id = $1`, id).Scan(&enabled); err != nil {
		return out, err
	}
	connection, _, err := Connect(ctx, q, kinds, box, id)
	if err != nil {
		return out, err
	}
	out, ok := connection.(T)
	if !ok || !enabled {
		return out, off
	}
	return out, nil
}

func (w *Worker) syncCertificates(ctx context.Context, id uuid.UUID, lister integrations.CertificateLister) (int, error) {
	rows, err := w.Store.Query(ctx, `SELECT s.external_id, c.revoked_at IS NOT NULL
		FROM sightings s JOIN certificates c ON c.id = s.certificate_id WHERE s.integration_id = $1 AND s.external_id IS NOT NULL`, id)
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
			parsed := certs.FromX509(c.X509)
			certID, _, err := store.SaveCertificate(ctx, tx, parsed)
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
			if err != nil {
				return err
			}
			return settle(ctx, tx, certID, parsed)
		})
	})
}

func (w *Worker) syncDeployments(ctx context.Context, id uuid.UUID, lister integrations.DeploymentLister) (int, error) {
	known := func(sha256 string) (found bool, err error) {
		err = w.Store.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates WHERE sha256 = $1)`, sha256).Scan(&found)
		return found, err
	}
	seen := []string{}
	skipped, err := lister.Deployments(ctx, known, func(d integrations.Deployment) error {
		seen = append(seen, d.ExternalID)
		return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error { return saveDeployment(ctx, tx, id, d) })
	})
	var gaps *integrations.Incomplete
	if err != nil && !errors.As(err, &gaps) {
		return skipped, err
	}
	if err := w.removeGone(ctx, "deployments", id, seen, gaps); err != nil {
		return skipped, err
	}
	if err := store.RemoveUnreported(ctx, w.Store); err != nil {
		return skipped, err
	}
	return skipped, err
}

// removeGone deletes what the integration no longer lists, except what it
// could not look for. The table is one with integration_id and external_id.
func (w *Worker) removeGone(ctx context.Context, table string, id uuid.UUID, seen []string, gaps *integrations.Incomplete) error {
	rows, err := w.Store.Query(ctx, `SELECT external_id FROM `+table+` WHERE integration_id = $1 AND NOT external_id = ANY($2)`, id, seen)
	if err != nil {
		return err
	}
	gone, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if gaps != nil {
		gone = slices.DeleteFunc(gone, gaps.Unread)
	}
	_, err = w.Store.Exec(ctx, `DELETE FROM `+table+` WHERE integration_id = $1 AND external_id = ANY($2)`, id, gone)
	return err
}

func (w *Worker) syncZones(ctx context.Context, id uuid.UUID, lister integrations.ZoneLister) error {
	zones, err := lister.Zones(ctx)
	var gaps *integrations.Incomplete
	if err != nil && !errors.As(err, &gaps) {
		return err
	}
	seen, names := []string{}, map[string]bool{}
	for _, z := range zones {
		names[z.Name] = true
		seen = append(seen, z.ExternalID)
		nameservers := []string{}
		for _, ns := range z.Nameservers {
			nameservers = append(nameservers, strings.ToLower(strings.TrimSuffix(ns, ".")))
		}
		if _, err := w.Store.Exec(ctx, `
			INSERT INTO dns_zones (integration_id, external_id, name, place, nameservers, provider) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (integration_id, external_id) DO UPDATE SET name = EXCLUDED.name, place = EXCLUDED.place,
				nameservers = EXCLUDED.nameservers, provider = EXCLUDED.provider, last_seen = now()`,
			id, z.ExternalID, z.Name, z.Place, nameservers, z.Provider); err != nil {
			return err
		}
	}
	if err := w.removeGone(ctx, "dns_zones", id, seen, gaps); err != nil {
		return err
	}
	if err := w.findHosts(ctx, names); err != nil {
		return err
	}
	return err
}

func saveDeployment(ctx context.Context, tx pgx.Tx, integrationID uuid.UUID, d integrations.Deployment) error {
	var id uuid.UUID
	r := d.Renewal
	if err := tx.QueryRow(ctx, `
		INSERT INTO deployments AS old (integration_id, external_id, name, place, auto_renews, renewal_state, renewal_detail, renewal_starts_at, names, ends_at, in_use, installable)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (integration_id, external_id) DO UPDATE SET name = EXCLUDED.name, place = EXCLUDED.place,
			auto_renews = EXCLUDED.auto_renews, renewal_state = EXCLUDED.renewal_state, renewal_detail = EXCLUDED.renewal_detail,
			renewal_starts_at = EXCLUDED.renewal_starts_at, names = EXCLUDED.names, ends_at = EXCLUDED.ends_at, in_use = EXCLUDED.in_use, installable = EXCLUDED.installable, last_seen = now(),
			renewal_since = CASE WHEN (old.renewal_state, old.renewal_detail) = (EXCLUDED.renewal_state, EXCLUDED.renewal_detail)
				THEN old.renewal_since ELSE now() END
		RETURNING id`,
		integrationID, d.ExternalID, d.Name, d.Place, r.Automatic, r.State, r.Detail, r.StartsAt, append([]string{}, d.Names...), d.EndsAt, !d.Unused, d.Installable).Scan(&id); err != nil {
		return err
	}
	serving := slices.Clone(d.Known)
	for _, c := range d.Certificates {
		parsed := certs.FromX509(c)
		if _, _, err := store.SaveCertificate(ctx, tx, parsed); err != nil {
			return err
		}
		serving = append(serving, parsed.SHA256)
	}
	var reported []uuid.UUID
	for _, c := range d.Reported {
		names := []string{}
		for _, n := range c.Names {
			names = append(names, strings.ToLower(n))
		}
		slices.Sort(names)
		certID, err := store.SaveReported(ctx, tx, id, store.Reported{
			Key: integrationID.String() + "/" + c.ExternalID, Name: d.Name, DNSNames: slices.Compact(names), Issuer: c.Issuer,
			KeyType: c.KeyType, SignatureAlgorithm: c.SignatureAlgorithm, NotBefore: c.NotBefore, NotAfter: c.NotAfter.Truncate(time.Second),
		})
		if err != nil {
			return err
		}
		reported = append(reported, certID)
	}
	return saveServing(ctx, tx, id, serving, reported)
}

// saveServing saves which certificates a deployment serves, by fingerprint or,
// if it only described them, by id.
func saveServing(ctx context.Context, tx pgx.Tx, id uuid.UUID, serving []string, reported []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO sightings (certificate_id, source, integration_id, deployment_id)
		SELECT c.id, 'integration', d.integration_id, d.id FROM certificates c, deployments d WHERE d.id = $1 AND (c.sha256 = ANY($2) OR c.id = ANY($3))
		ON CONFLICT ON CONSTRAINT sightings_once DO UPDATE SET last_seen = now(), current = true`, id, serving, reported); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sightings SET current = false
		WHERE deployment_id = $1 AND current AND certificate_id NOT IN (SELECT id FROM certificates WHERE sha256 = ANY($2) OR id = ANY($3))`, id, serving, reported); err != nil {
		return err
	}
	// Someone may have finished on the platform what was given up here.
	_, err := tx.Exec(ctx, `
		WITH done AS (
			UPDATE certificate_requests r SET status = 'installed', detail = '', step_at = now()
			FROM sightings s, managed_certificates m
			WHERE r.deployment_id = $1 AND r.status IN ('failed', 'rejected') AND s.deployment_id = $1 AND s.current
				AND s.certificate_id = r.certificate_id AND m.id = r.managed_id AND m.certificate_id = r.replaces_id
			RETURNING r.*)
		UPDATE managed_certificates m SET certificate_id = r.certificate_id, integration_id = CASE WHEN r.moves THEN r.integration_id ELSE m.integration_id END,
			profile = CASE WHEN r.moves THEN r.profile ELSE m.profile END, profile_name = CASE WHEN r.moves THEN r.profile_name ELSE m.profile_name END,
			fields = CASE WHEN r.moves THEN r.fields ELSE m.fields END
		FROM done r WHERE m.id = r.managed_id
			AND NOT EXISTS (SELECT 1 FROM managed_certificates o WHERE o.certificate_id = r.certificate_id)`, id)
	return err
}

func (w *Worker) syncDomains(ctx context.Context, id uuid.UUID, lister integrations.DomainLister) error {
	domains, err := lister.Domains(ctx)
	if err != nil {
		return err
	}
	if err := pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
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
	}); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, d := range domains {
		names[d.Name] = true
	}
	return w.findHosts(ctx, names)
}

// findHosts looks up who hosts the DNS of each domain or zone.
func (w *Worker) findHosts(ctx context.Context, names map[string]bool) error {
	if len(names) == 0 {
		return nil
	}
	if !dnshost.Works(ctx, w.Resolver) {
		slog.Warn("this server cannot look up public names, so the DNS host of each domain is not known. CLM_DNS_SERVER can name a DNS server that can")
		return ctx.Err()
	}
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(8)
	for name := range names {
		group.Go(func() error {
			host, err := dnshost.Find(ctx, w.Resolver, name)
			if err != nil {
				// What was found before is a better answer than none.
				slog.Warn("nameservers not found out", "domain", name, "error", err)
				return ctx.Err()
			}
			_, err = w.Store.Exec(ctx, `
				INSERT INTO domain_dns (domain, zone, nameservers, provider) VALUES ($1, $2, $3, $4)
				ON CONFLICT (domain) DO UPDATE SET zone = EXCLUDED.zone, nameservers = EXCLUDED.nameservers,
					provider = EXCLUDED.provider, checked_at = now()`,
				name, host.Zone, append([]string{}, host.Nameservers...), dnshost.Provider(host.Nameservers))
			return err
		})
	}
	return group.Wait()
}
