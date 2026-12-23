package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/dnshost"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	validation = "Domain validation" // the actor in the audit log

	// unseenFor is how long after writing a record the CA is asked to look even
	// if we cannot see it. Some networks show their own version of the DNS.
	unseenFor = 10 * time.Minute
)

type dnsRecord struct {
	ID, Integration *uuid.UUID
	Target, Value   string
	Zone            integrations.Zone
	WrittenAt       *time.Time
}

// prove puts the records that a CA wants into the public DNS, and tells the CA
// once they are there. It returns what it waits for.
func (w *Worker) prove(ctx context.Context, r request, ca integrations.Validator, records []integrations.Record) (string, error) {
	var waits []string
	wait := func(why string) {
		if !slices.Contains(waits, why) {
			waits = append(waits, why)
		}
	}
	for _, want := range records {
		// Guessing here could write the record to the wrong place.
		target, err := dnshost.Follow(ctx, w.Resolver, want.Name)
		if err != nil {
			wait(fmt.Sprintf("The DNS of %s could not be looked up: %v.", want.Name, err))
			continue
		}
		d := dnsRecord{Target: target, Value: want.Value}
		if err := w.Store.QueryRow(ctx, `INSERT INTO dns_records AS d (request_id, name, value, target) VALUES ($1, $2, $3, $4)
			ON CONFLICT (request_id, name, value) DO UPDATE SET target = CASE WHEN d.integration_id IS NULL THEN EXCLUDED.target ELSE d.target END
			RETURNING id, integration_id, target, zone_id, zone, written_at`, r.ID, want.Name, want.Value, target).Scan(
			&d.ID, &d.Integration, &d.Target, &d.Zone.ExternalID, &d.Zone.Name, &d.WrittenAt); err != nil {
			return "", err
		}
		host, err := dnshost.Find(ctx, w.Resolver, d.Target)
		if err != nil {
			wait(fmt.Sprintf("Who hosts the DNS of %s could not be looked up: %v.", d.Target, err))
			continue
		}
		byHand := ""
		if d.WrittenAt == nil {
			if byHand, err = w.write(ctx, &d, host); err != nil {
				wait(fmt.Sprintf("The TXT record %s could not be written: %v.", d.Target, err))
				continue
			}
		}
		found, err := w.Resolver.PublicTXT(ctx, host.Nameservers, d.Target)
		switch {
		case err == nil && slices.Contains(found, d.Value):
			if _, err := w.Store.Exec(ctx, `UPDATE dns_records SET seen_at = COALESCE(seen_at, now()) WHERE id = $1`, d.ID); err != nil {
				return "", err
			}
		case d.WrittenAt != nil && time.Since(*d.WrittenAt) > unseenFor:
		case d.WrittenAt != nil:
			wait("Waiting until the DNS records are public.")
		default:
			wait(byHand)
		}
	}
	if len(waits) > 0 {
		return strings.Join(waits, " "), nil
	}
	return "The CA is checking the DNS records.", ca.Confirm(ctx, *r.ExternalID)
}

// write adds the record to the zone that the world uses, if this server may.
// If not, it says why someone has to do that by hand.
func (w *Worker) write(ctx context.Context, d *dnsRecord, host dnshost.Host) (byHand string, err error) {
	var name, kind string
	var may bool
	err = w.Store.QueryRow(ctx, `
		SELECT z.integration_id, z.external_id, z.name, z.place, i.name, i.enabled AND COALESCE(i.settings ->> $3 = $4, false) AS may, i.kind
		FROM dns_zones z JOIN integrations i ON i.id = z.integration_id
		WHERE z.name = $1 AND zone_in_use(z, $2, $5) ORDER BY may DESC, i.name, z.place LIMIT 1`,
		host.Zone, host.Nameservers, integrations.WritingSetting, integrations.WritingOn, dnshost.Provider(host.Nameservers)).Scan(
		&d.Integration, &d.Zone.ExternalID, &d.Zone.Name, &d.Zone.Place, &name, &may, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		d.Integration = nil
		if host.Zone == "" {
			return fmt.Sprintf("%s has no public DNS zone.", d.Target), nil
		}
		return fmt.Sprintf("Someone has to add the TXT record %s by hand, because the zone %s is at %s and not in a system that is connected here.",
			d.Target, host.Zone, dnshost.Provider(host.Nameservers)), nil
	}
	if err != nil {
		return "", err
	}
	if !may {
		d.Integration = nil
		why := "writing validation records is turned off for " + name
		i := slices.IndexFunc(w.Kinds, func(k integrations.Kind) bool { return k.ID == kind })
		if i >= 0 && !slices.ContainsFunc(w.Kinds[i].Fields, func(f integrations.Field) bool { return f.Name == integrations.WritingSetting }) {
			why = "the zones in " + name + " can only be read here"
		}
		return fmt.Sprintf("Someone has to add the TXT record %s by hand, because %s.", d.Target, why), nil
	}
	writer, err := connectAs[integrations.RecordWriter](ctx, w.Store, w.Kinds, w.Secrets, *d.Integration, ErrNotWriting)
	if err != nil {
		return "", err
	}
	if _, err := w.Store.Exec(ctx, `UPDATE dns_records SET integration_id = $2, zone_id = $3, zone = $4, place = $5 WHERE id = $1`,
		d.ID, d.Integration, d.Zone.ExternalID, d.Zone.Name, d.Zone.Place); err != nil {
		return "", err
	}
	return "", pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		if err := lockRecord(ctx, tx, d.Target); err != nil {
			return err
		}
		if err := writer.AddTXT(ctx, d.Zone, d.Target, d.Value); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE dns_records SET written_at = now() WHERE id = $1 RETURNING written_at`, d.ID).Scan(&d.WrittenAt); err != nil {
			return err
		}
		return store.Audit(ctx, tx, validation, "dns.record_added", d.Target, map[string]any{"integration": name, "zone": d.Zone.Name})
	})
}

// lockRecord keeps two changes to one record apart. Some systems only take a
// record as a whole, so one change would undo the other.
func lockRecord(ctx context.Context, tx pgx.Tx, name string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('dns record ' || $1, 0))`, name)
	return err
}

// removeRecords cleans up the records that no CA needs any more.
func (w *Worker) removeRecords(ctx context.Context) error {
	for {
		found, err := w.removeRecord(ctx)
		if err != nil || !found {
			return err
		}
	}
}

func (w *Worker) removeRecord(ctx context.Context) (found bool, err error) {
	err = pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		var d dnsRecord
		err := tx.QueryRow(ctx, `
			SELECT d.id, d.integration_id, d.target, d.value, d.zone_id, d.zone, d.place
			FROM dns_records d LEFT JOIN certificate_requests r ON r.id = d.request_id
			WHERE d.next_try_at <= now() AND r.status IS DISTINCT FROM 'waiting'
			ORDER BY d.next_try_at LIMIT 1 FOR UPDATE OF d SKIP LOCKED`).Scan(
			&d.ID, &d.Integration, &d.Target, &d.Value, &d.Zone.ExternalID, &d.Zone.Name, &d.Zone.Place)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if d.Integration != nil {
			if err := w.unwrite(ctx, tx, d); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// A leftover record does no harm, so it is not worth an alert.
				slog.Warn("validation record not removed", "name", d.Target, "error", err)
				_, err := tx.Exec(ctx, `UPDATE dns_records SET next_try_at = now() + interval '1 hour' WHERE id = $1`, d.ID)
				return err
			}
			if err := store.Audit(ctx, tx, validation, "dns.record_removed", d.Target, map[string]any{"zone": d.Zone.Name}); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM dns_records WHERE id = $1`, d.ID)
		return err
	})
	return found, err
}

func (w *Worker) unwrite(ctx context.Context, tx pgx.Tx, d dnsRecord) error {
	if err := lockRecord(ctx, tx, d.Target); err != nil {
		return err
	}
	// A CA may ask for the same value again for another request.
	var shared bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM dns_records WHERE target = $1 AND value = $2 AND id <> $3)`,
		d.Target, d.Value, d.ID).Scan(&shared); err != nil || shared {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	writer, err := connectAs[integrations.RecordWriter](ctx, tx, w.Kinds, w.Secrets, *d.Integration, ErrNotWriting)
	if err != nil {
		return err
	}
	return writer.RemoveTXT(ctx, d.Zone, d.Target, d.Value)
}
