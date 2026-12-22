package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/auth"
	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/netscan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	scannerPrefix = "clmscan_"
	// forScanners is the x-min-role of what only scanners may call.
	forScanners = "scanner"
	// missedScans is how many complete scans in a row must miss a server
	// before it counts as gone. Machines restart and connections fail.
	missedScans = 3
)

const scannerQuery = `
	SELECT s.id, s.name, s.enabled, s.ranges, s.excluded, s.ports, s.per_second, s.scan_minutes, s.adds, s.version,
	       COALESCE(s.last_seen_at > now() - interval '3 minutes', false), s.last_seen_at, s.scan_size,
	       CASE WHEN s.scan_id IS NOT NULL THEN jsonb_build_object('position', s.scan_position, 'startedAt', s.scan_started_at) END,
	       s.last_scan_at, CASE WHEN s.enabled AND s.scan_id IS NULL THEN s.next_scan_at END,
	       (SELECT count(*)::int FROM locations WHERE scanner_id = s.id AND missed < $1)
	FROM scanners s `

func scanScanner(row pgx.CollectableRow) (s Scanner, err error) {
	in := &s.Settings
	return s, row.Scan(&s.Id, &in.Name, &in.Enabled, &in.Ranges, &in.Excluded, &in.Ports, &in.PerSecond, &in.ScanMinutes, &in.Adds, &s.Version,
		&s.Connected, &s.LastSeenAt, &s.Size, &s.Scan, &s.LastScanAt, &s.NextScanAt, &s.ServerCount)
}

func oneScanner(ctx context.Context, q store.Querier, id uuid.UUID) (Scanner, error) {
	rows, err := q.Query(ctx, scannerQuery+`WHERE s.id = $2`, missedScans, id)
	if err != nil {
		return Scanner{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanScanner)
}

func (s *Server) ListScanners(ctx context.Context, _ ListScannersRequestObject) (ListScannersResponseObject, error) {
	rows, err := s.Store.Query(ctx, scannerQuery+`ORDER BY lower(s.name)`, missedScans)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, scanScanner)
	return ListScanners200JSONResponse(list(items)), err
}

func (s *Server) GetScanner(ctx context.Context, r GetScannerRequestObject) (GetScannerResponseObject, error) {
	out, err := oneScanner(ctx, s.Store, r.Id)
	return GetScanner200JSONResponse(out), err
}

// checkScanner tidies what was entered and returns the size of a scan.
func (s *Server) checkScanner(in *ScannerInput) (int64, error) {
	tidy := func(lines []string) []string {
		out := []string{}
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
		return out
	}
	in.Name, in.Ports = strings.TrimSpace(in.Name), strings.TrimSpace(in.Ports)
	in.Ranges, in.Excluded = tidy(in.Ranges), tidy(in.Excluded)
	if in.Name == "" {
		return 0, problem(http.StatusBadRequest, "invalid_settings", "Enter a name")
	}
	plan, err := netscan.NewPlan(in.Ranges, in.Excluded, in.Ports, s.ScanLocal)
	if err != nil {
		return 0, problem(http.StatusBadRequest, "invalid_settings", "%v", err)
	}
	return plan.Size(), nil
}

func scannerNameTaken(err error) error {
	if violates(err, "scanners_name_key") {
		return problem(http.StatusConflict, "name_taken", "A scanner with that name already exists")
	}
	return err
}

func (s *Server) CreateScanner(ctx context.Context, r CreateScannerRequestObject) (CreateScannerResponseObject, error) {
	in := *r.Body
	size, err := s.checkScanner(&in)
	if err != nil {
		return nil, err
	}
	secret, hash := auth.NewSecret(scannerPrefix)
	out := NewScanner{Token: secret}
	err = s.change(ctx, "scanner.created", func(tx pgx.Tx) (string, map[string]any, error) {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `INSERT INTO scanners (name, token_hash, enabled, ranges, excluded, ports, per_second, scan_minutes, adds, scan_size)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
			in.Name, hash, in.Enabled, in.Ranges, in.Excluded, in.Ports, in.PerSecond, in.ScanMinutes, in.Adds, size).Scan(&id)
		if err != nil {
			return "", nil, scannerNameTaken(err)
		}
		out.Scanner, err = oneScanner(ctx, tx, id)
		return in.Name, map[string]any{"settings": in}, err
	})
	return CreateScanner201JSONResponse(out), err
}

func (s *Server) UpdateScanner(ctx context.Context, r UpdateScannerRequestObject) (UpdateScannerResponseObject, error) {
	in := *r.Body
	size, err := s.checkScanner(&in)
	if err != nil {
		return nil, err
	}
	var out Scanner
	err = s.change(ctx, "scanner.changed", func(tx pgx.Tx) (string, map[string]any, error) {
		old, err := lockScanner(ctx, tx, r.Id)
		if err != nil {
			return "", nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE scanners SET name = $2, enabled = $3, ranges = $4, excluded = $5, ports = $6, per_second = $7,
				scan_minutes = $8, adds = $9, scan_size = $10,
				next_scan_at = CASE WHEN last_scan_at IS NULL THEN now() ELSE scan_started_at + make_interval(mins => $8) END WHERE id = $1`,
			r.Id, in.Name, in.Enabled, in.Ranges, in.Excluded, in.Ports, in.PerSecond, in.ScanMinutes, in.Adds, size); err != nil {
			return "", nil, scannerNameTaken(err)
		}
		was := old.Settings
		if !in.Enabled || !slices.Equal(was.Ranges, in.Ranges) || !slices.Equal(was.Excluded, in.Excluded) ||
			was.Ports != in.Ports {
			_, err = tx.Exec(ctx, `UPDATE scanners SET scan_id = NULL, next_scan_at = now() WHERE id = $1`, r.Id)
		} else if was.PerSecond != in.PerSecond {
			// Under a new id, the scanner has to ask again. It carries on from the same position.
			_, err = tx.Exec(ctx, `UPDATE scanners SET scan_id = gen_random_uuid() WHERE id = $1 AND scan_id IS NOT NULL`, r.Id)
		}
		if err != nil {
			return "", nil, err
		}
		out, err = oneScanner(ctx, tx, r.Id)
		return in.Name, map[string]any{"settings": in}, err
	})
	return UpdateScanner200JSONResponse(out), err
}

func lockScanner(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Scanner, error) {
	if _, err := tx.Exec(ctx, `SELECT FROM scanners WHERE id = $1 FOR UPDATE`, id); err != nil {
		return Scanner{}, err
	}
	return oneScanner(ctx, tx, id)
}

func (s *Server) DeleteScanner(ctx context.Context, r DeleteScannerRequestObject) (DeleteScannerResponseObject, error) {
	err := s.change(ctx, "scanner.deleted", func(tx pgx.Tx) (name string, _ map[string]any, err error) {
		err = tx.QueryRow(ctx, `DELETE FROM scanners WHERE id = $1 RETURNING name`, r.Id).Scan(&name)
		return name, nil, err
	})
	return DeleteScanner204Response{}, err
}

func (s *Server) ReplaceScannerToken(ctx context.Context, r ReplaceScannerTokenRequestObject) (ReplaceScannerTokenResponseObject, error) {
	secret, hash := auth.NewSecret(scannerPrefix)
	out := NewScanner{Token: secret}
	err := s.change(ctx, "scanner.token_replaced", func(tx pgx.Tx) (name string, _ map[string]any, err error) {
		if err := tx.QueryRow(ctx, `UPDATE scanners SET token_hash = $2 WHERE id = $1 RETURNING name`, r.Id, hash).Scan(&name); err != nil {
			return "", nil, err
		}
		out.Scanner, err = oneScanner(ctx, tx, r.Id)
		return name, nil, err
	})
	return ReplaceScannerToken200JSONResponse(out), err
}

func (s *Server) StartScan(ctx context.Context, r StartScanRequestObject) (StartScanResponseObject, error) {
	var enabled bool
	err := s.Store.QueryRow(ctx, `UPDATE scanners SET next_scan_at = CASE WHEN enabled AND scan_id IS NULL THEN now() ELSE next_scan_at END
		WHERE id = $1 RETURNING enabled`, r.Id).Scan(&enabled)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, problem(http.StatusConflict, "disabled", "This scanner is turned off")
	}
	out, err := oneScanner(ctx, s.Store, r.Id)
	return StartScan202JSONResponse(out), err
}

func (s *Server) ListScannedServers(ctx context.Context, r ListScannedServersRequestObject) (ListScannedServersResponseObject, error) {
	q := "%"
	if r.Params.Q != nil {
		q = strings.ToLower(contains(*r.Params.Q))
	}
	const from = ` FROM locations l JOIN scanners n ON n.id = l.scanner_id
		CROSS JOIN LATERAL (
			SELECT COALESCE(jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'notAfter', c.not_after, 'status', c.status) ORDER BY c.not_after), '[]') AS certificates,
			       COALESCE(bool_or(lower(c.name) LIKE $1), false) AS named
			FROM sightings s JOIN certificate_inventory c ON c.id = s.certificate_id
			WHERE s.location_id = l.id AND s.current) c
		WHERE ($2::uuid IS NULL OR n.id = $2) AND (l.host LIKE $1 OR l.dns_name LIKE $1 OR c.named
			OR EXISTS (SELECT 1 FROM jsonb_array_elements(l.left_out) x WHERE lower(x ->> 'name') LIKE $1))`
	var out ScannedServerPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, q, r.Params.ScannerId).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `SELECT l.id, l.host, l.port, l.dns_name, n.name, l.created_at, l.last_checked_at, l.missed < $3, c.certificates, l.left_out`+from+`
		ORDER BY l.missed >= $3, l.host::inet, l.port, lower(n.name) LIMIT $4 OFFSET $5`, q, r.Params.ScannerId, missedScans, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x ScannedServer, err error) {
		return x, row.Scan(&x.Id, &x.Address, &x.Port, &x.DnsName, &x.Scanner, &x.FirstSeen, &x.LastSeen, &x.Current, &x.Certificates, &x.LeftOut)
	})
	out.Items = list(items)
	return ListScannedServers200JSONResponse(out), err
}

// scannerFrom is the scanner that makes a request, or nil if a person does.
func scannerFrom(ctx context.Context) *uuid.UUID {
	id, _ := ctx.Value(scannerKey).(*uuid.UUID)
	return id
}

func (s *Server) fromScannerToken(ctx context.Context, secret string) (*uuid.UUID, error) {
	var id uuid.UUID
	err := s.Store.QueryRow(ctx, `SELECT id FROM scanners WHERE token_hash = $1`, auth.HashSecret(secret)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &id, err
}

func (s *Server) AskForWork(ctx context.Context, r AskForWorkRequestObject) (AskForWorkResponseObject, error) {
	id := *scannerFrom(ctx)
	// Starts a scan if one is due. One under way is handed out again.
	if _, err := s.Store.Exec(ctx, `UPDATE scanners SET last_seen_at = now(), version = $2,
			scan_position = CASE WHEN start THEN 0 ELSE scan_position END,
			scan_started_at = CASE WHEN start THEN now() ELSE scan_started_at END,
			scan_id = CASE WHEN start THEN gen_random_uuid() ELSE scan_id END
		FROM (SELECT id AS due, enabled AND scan_id IS NULL AND next_scan_at <= now() AS start FROM scanners WHERE id = $1 FOR UPDATE) x
		WHERE id = due`, id, r.Body.Version); err != nil {
		return nil, err
	}
	rows, err := s.Store.Query(ctx, `SELECT CASE WHEN enabled AND scan_id IS NOT NULL THEN jsonb_build_object('id', scan_id, 'ranges', ranges,
		'excluded', excluded, 'ports', ports, 'perSecond', per_second, 'position', scan_position, 'size', scan_size) END FROM scanners WHERE id = $1`, id)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (w ScanWork, err error) { return w, row.Scan(&w.Scan) })
	return AskForWork200JSONResponse(out), err
}

// servedThere is what a scanner found at one address.
type servedThere struct {
	address      netip.AddrPort
	dnsName      string
	certificates []*x509.Certificate
}

func readResults(in *ScanResults) ([]servedThere, error) {
	out := []servedThere{}
	for _, x := range in.Servers {
		address, err := netip.ParseAddr(x.Address)
		if err != nil {
			return nil, problem(http.StatusBadRequest, "invalid_results", "%q is not an address", x.Address)
		}
		found := servedThere{address: netip.AddrPortFrom(address.Unmap(), uint16(x.Port)), dnsName: strings.ToLower(x.DnsName)}
		for _, text := range x.Certificates {
			block, _ := pem.Decode([]byte(text))
			if block == nil || block.Type != "CERTIFICATE" {
				return nil, problem(http.StatusBadRequest, "invalid_results", "What was found at %s is not a certificate", found.address)
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, problem(http.StatusBadRequest, "invalid_results", "The certificate at %s could not be read: %v", found.address, err)
			}
			found.certificates = append(found.certificates, c)
		}
		out = append(out, found)
	}
	slices.SortFunc(out, func(a, b servedThere) int { return a.address.Compare(b.address) })
	return out, nil
}

// authorities leaves out what cannot be read, because it only completes chains.
func authorities(in *ScanResults) (out []*x509.Certificate) {
	if in.Authorities == nil {
		return nil
	}
	for _, text := range *in.Authorities {
		if block, _ := pem.Decode([]byte(text)); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

func (s *Server) ReportScan(ctx context.Context, r ReportScanRequestObject) (ReportScanResponseObject, error) {
	servers, err := readResults(r.Body)
	if err != nil {
		return nil, err
	}
	id := *scannerFrom(ctx)
	err = pgx.BeginFunc(ctx, s.Store, func(tx pgx.Tx) error {
		scanner, err := lockScanner(ctx, tx, id)
		if err != nil {
			return err
		}
		var current *uuid.UUID
		if err := tx.QueryRow(ctx, `UPDATE scanners SET last_seen_at = now() WHERE id = $1 RETURNING scan_id`, id).Scan(&current); err != nil {
			return err
		}
		if current == nil || *current != r.Body.ScanId {
			return problem(http.StatusConflict, "scan_ended", "This scan has ended or was replaced by another")
		}
		in := scanner.Settings
		plan, err := netscan.NewPlan(in.Ranges, in.Excluded, in.Ports, s.ScanLocal)
		if err != nil {
			return err
		}
		if r.Body.Position > plan.Size() {
			return problem(http.StatusBadRequest, "invalid_results", "The position is past the end of the scan")
		}
		if err := store.SaveCAs(ctx, tx, authorities(r.Body)); err != nil {
			return err
		}
		ids, err := saveFound(ctx, tx, servers, in.Adds)
		if err != nil {
			return err
		}
		for _, found := range servers {
			// A scanner is only trusted with what it was asked to look at.
			if !plan.Contains(found.address) {
				return problem(http.StatusBadRequest, "invalid_results", "%s is not part of this scan", found.address)
			}
			if err := saveServer(ctx, tx, id, found, ids); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE scanners SET scan_position = GREATEST(scan_position, $2) WHERE id = $1`, id, r.Body.Position); err != nil {
			return err
		}
		if r.Body.Position < plan.Size() {
			return nil
		}
		return finishScan(ctx, tx, id, plan)
	})
	return ReportScan204Response{}, err
}

// saveFound returns the ids, by fingerprint, of the certificates that are in
// the inventory, after adding the new ones that belong there.
func saveFound(ctx context.Context, tx pgx.Tx, servers []servedThere, adds ScannerInputAdds) (map[string]uuid.UUID, error) {
	all, selfSigned := map[string]*certs.Certificate{}, map[string]bool{}
	var order []string
	for _, found := range servers {
		for _, x := range found.certificates {
			c := certs.FromX509(x)
			if all[c.SHA256] == nil {
				all[c.SHA256] = c
				selfSigned[c.SHA256] = bytes.Equal(x.RawSubject, x.RawIssuer)
				order = append(order, c.SHA256)
			}
		}
	}
	ids := map[string]uuid.UUID{}
	rows, err := tx.Query(ctx, `SELECT sha256, id FROM certificates WHERE sha256 = ANY($1)`, order)
	if err != nil {
		return nil, err
	}
	var sha string
	var id uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&sha, &id}, func() error { ids[sha] = id; return nil }); err != nil {
		return nil, err
	}
	// The same order as imports, so that the two cannot deadlock.
	slices.Sort(order)
	for _, sha := range order {
		if _, known := ids[sha]; known {
			continue
		}
		var err error
		if adds == ScannerInputAddsNone || adds == ScannerInputAddsIssued && selfSigned[sha] {
			// The public logs may already have told about it.
			id, err = store.CompleteLogged(ctx, tx, all[sha])
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
		} else {
			id, _, err = store.SaveCertificate(ctx, tx, all[sha])
		}
		if err != nil {
			return nil, err
		}
		ids[sha] = id
	}
	return ids, nil
}

func saveServer(ctx context.Context, tx pgx.Tx, scanner uuid.UUID, found servedThere, ids map[string]uuid.UUID) error {
	known, leftOut := []uuid.UUID{}, []LeftOutCertificate{}
	for _, x := range found.certificates {
		c := certs.FromX509(x)
		if id, ok := ids[c.SHA256]; ok {
			known = append(known, id)
		} else {
			leftOut = append(leftOut, LeftOutCertificate{Name: c.Name, Issuer: c.Issuer, NotAfter: c.NotAfter, Sha256: c.SHA256})
		}
	}
	var location uuid.UUID
	err := tx.QueryRow(ctx, `
		INSERT INTO locations (host, port, scanner_id, dns_name, left_out, last_checked_at, next_check_at) VALUES ($1, $2, $3, $4, $5, now(), 'infinity')
		ON CONFLICT ON CONSTRAINT locations_once DO UPDATE SET dns_name = EXCLUDED.dns_name, left_out = EXCLUDED.left_out, last_checked_at = now(), missed = 0
		RETURNING id`, found.address.Addr().String(), found.address.Port(), scanner, found.dnsName, leftOut).Scan(&location)
	if err != nil {
		return err
	}
	for _, id := range known {
		if err := store.SaveSighting(ctx, tx, id, "scan", &location); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE sightings SET current = false WHERE location_id = $1 AND current AND NOT certificate_id = ANY($2)`, location, known)
	return err
}

func finishScan(ctx context.Context, tx pgx.Tx, id uuid.UUID, plan *netscan.Plan) error {
	var started time.Time
	if err := tx.QueryRow(ctx, `UPDATE scanners SET scan_id = NULL, last_scan_at = now(),
			next_scan_at = GREATEST(now(), scan_started_at + make_interval(mins => scan_minutes))
		WHERE id = $1 RETURNING scan_started_at`, id).Scan(&started); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id, host, port FROM locations WHERE scanner_id = $1`, id)
	if err != nil {
		return err
	}
	var location uuid.UUID
	var host string
	var port uint16
	outside := []uuid.UUID{}
	if _, err := pgx.ForEachRow(rows, []any{&location, &host, &port}, func() error {
		address, err := netip.ParseAddr(host)
		if err == nil && !plan.Contains(netip.AddrPortFrom(address, port)) {
			outside = append(outside, location)
		}
		return err
	}); err != nil {
		return err
	}
	// The scanner no longer looks there, so it cannot tell what is there.
	if _, err := tx.Exec(ctx, `DELETE FROM locations WHERE id = ANY($1)`, outside); err != nil {
		return err
	}
	// If nothing at all was found, the scanner itself was more likely cut off.
	if _, err := tx.Exec(ctx, `UPDATE locations SET missed = missed + 1 WHERE scanner_id = $1 AND last_checked_at < $2
		AND EXISTS (SELECT 1 FROM locations WHERE scanner_id = $1 AND last_checked_at >= $2)`, id, started); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE sightings SET current = false WHERE current AND location_id IN
		(SELECT id FROM locations WHERE scanner_id = $1 AND missed >= $2)`, id, missedScans)
	return err
}
