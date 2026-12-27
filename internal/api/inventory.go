package api

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

const certificateColumns = `id, COALESCE(sha256, ''), sha256 IS NULL, name, dns_names, issuer, serial, not_before, not_after, key_type,
	status, owner_team_id, owner_name, location_count, certificate_sources(id), first_seen`

// groupOrder is the order of the certificates for the same names.
const groupOrder = `status = 'replaced', location_count = 0, not_after, key_type, id`

// revokedUnseen is the condition for certificates that withoutRevoked leaves out.
const revokedUnseen = `(status = 'revoked' AND location_count = 0)`

func certificateFields(c *Certificate, ownerID **uuid.UUID, ownerName **string) []any {
	return []any{&c.Id, &c.Sha256, &c.Reported, &c.Name, &c.DnsNames, &c.Issuer, &c.Serial, &c.NotBefore, &c.NotAfter, &c.KeyType,
		&c.Status, ownerID, ownerName, &c.LocationCount, &c.Sources, &c.FirstSeen}
}

func setOwner(c *Certificate, id *uuid.UUID, name *string) {
	if id != nil {
		c.Owner = &struct {
			Id   uuid.UUID `json:"id"`
			Name string    `json:"name"`
		}{*id, *name}
	}
}

func scanCertificate(row pgx.CollectableRow) (c Certificate, err error) {
	var ownerID *uuid.UUID
	var ownerName *string
	err = row.Scan(certificateFields(&c, &ownerID, &ownerName)...)
	setOwner(&c, ownerID, ownerName)
	return c, err
}

// matching is the condition for the certificates that the filters choose.
func (p ListCertificatesParams) matching() (sql string, args []any) {
	where := []string{"true"}
	filter := func(sql string, value any) {
		args = append(args, value)
		where = append(where, strings.ReplaceAll(sql, "?", "$"+strconv.Itoa(len(args))))
	}
	if p.Q != nil && strings.TrimSpace(*p.Q) != "" {
		q := strings.ToLower(contains(*p.Q))
		filter(`(lower(name) LIKE ? OR lower(issuer) LIKE ? OR array_to_string(dns_names, ' ') LIKE ?)`, q)
		// Serials and fingerprints are often pasted with separators.
		hex := strings.NewReplacer(":", "", " ", "").Replace(strings.Trim(q, "%"))
		if len(hex) >= 6 {
			last := len(where) - 1
			args = append(args, "%"+hex+"%")
			where[last] = strings.TrimSuffix(where[last], ")") + fmt.Sprintf(` OR serial LIKE $%d OR sha256 LIKE $%d)`, len(args), len(args))
		}
	}
	if p.Status != nil {
		filter(`status = ?`, string(*p.Status))
	}
	if p.OwnerTeamId != nil {
		filter(`owner_team_id = ?`, *p.OwnerTeamId)
	}
	if p.Unowned != nil {
		filter(`(owner_team_id IS NULL) = ?`, *p.Unowned)
	}
	if p.LocationUnknown != nil {
		filter(`(location_count = 0) = ?`, *p.LocationUnknown)
	}
	if p.WithoutRevoked != nil && *p.WithoutRevoked {
		where = append(where, "NOT "+revokedUnseen)
	}
	return strings.Join(where, " AND "), args
}

func (s *Server) ListCertificates(ctx context.Context, r ListCertificatesRequestObject) (ListCertificatesResponseObject, error) {
	p := r.Params
	where, args := p.matching()
	order := "not_after, id"
	if p.Sort != nil {
		switch *p.Sort {
		case CertificateOrderMinusNotAfter:
			order = "not_after DESC, id"
		case CertificateOrderName:
			order = "lower(name), not_after, id"
		case CertificateOrderMinusFirstSeen:
			order = "first_seen DESC, id"
		}
	}
	from := ` FROM certificate_inventory WHERE ` + where

	var out CertificatePage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(p.Limit, p.Offset)
	rows, err := s.Store.Query(ctx, `SELECT `+certificateColumns+from+
		fmt.Sprintf(` ORDER BY %s LIMIT %d OFFSET %d`, order, limit, offset), args...)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, scanCertificate)
	out.Items = list(items)
	return ListCertificates200JSONResponse(out), err
}

func (s *Server) ListCertificateGroups(ctx context.Context, r ListCertificateGroupsRequestObject) (ListCertificateGroupsResponseObject, error) {
	p := ListCertificatesParams(r.Params)
	where, args := p.matching()
	order := "COALESCE(min(not_after) FILTER (WHERE status <> 'replaced'), min(not_after))"
	if p.Sort != nil {
		switch *p.Sort {
		case CertificateOrderMinusNotAfter:
			order = "max(not_after) DESC"
		case CertificateOrderName:
			order = "min(lower(name))"
		case CertificateOrderMinusFirstSeen:
			order = "max(first_seen) DESC"
		}
	}
	others := "true"
	if p.WithoutRevoked != nil && *p.WithoutRevoked {
		others = "NOT " + revokedUnseen
	}
	matching := `WITH matching AS MATERIALIZED (SELECT *, names_group(id, dns_names) AS names FROM certificate_inventory WHERE ` + where + `)`

	out := CertificateGroupPage{Items: []CertificateGroup{}}
	limit, offset := page(p.Limit, p.Offset)
	rows, err := s.Store.Query(ctx, matching+fmt.Sprintf(`, groups AS (
			SELECT names, row_number() OVER (ORDER BY %s, names) AS position, count(*) AS matched
			FROM matching GROUP BY names ORDER BY position LIMIT %d OFFSET %d)
		SELECT (SELECT count(DISTINCT names) FROM matching), (SELECT count(*) FROM matching),
			position, (SELECT count(*) FROM certificate_inventory c WHERE names_group(c.id, c.dns_names) = names AND %s) - matched, `, order, limit, offset, others)+
		certificateColumns+` FROM groups JOIN matching USING (names) ORDER BY position, `+groupOrder, args...)
	if err != nil {
		return nil, err
	}
	last := 0
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Certificate, err error) {
		var position, others int
		var ownerID *uuid.UUID
		var ownerName *string
		if err := row.Scan(append([]any{&out.Total, &out.CertificateTotal, &position, &others}, certificateFields(&c, &ownerID, &ownerName)...)...); err != nil {
			return c, err
		}
		setOwner(&c, ownerID, ownerName)
		if position != last {
			last = position
			out.Items = append(out.Items, CertificateGroup{Name: c.Name, DnsNames: c.DnsNames, OtherCount: others})
		}
		g := &out.Items[len(out.Items)-1]
		g.Certificates = append(g.Certificates, c)
		return c, nil
	})
	if err == nil && len(out.Items) == 0 && offset > 0 { // past the last page, so no row had the totals
		err = s.Store.QueryRow(ctx, matching+` SELECT count(DISTINCT names), count(*) FROM matching`, args...).Scan(&out.Total, &out.CertificateTotal)
	}
	return ListCertificateGroups200JSONResponse(out), err
}

func (s *Server) GetCertificateSummary(ctx context.Context, r GetCertificateSummaryRequestObject) (GetCertificateSummaryResponseObject, error) {
	var out CertificateSummary
	err := s.Store.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE counts), count(*) FILTER (WHERE status = 'expired'), count(*) FILTER (WHERE status = 'expiring'), count(*) FILTER (WHERE status = 'revoked'),
		       count(*) FILTER (WHERE counts AND owner_team_id IS NULL), count(*) FILTER (WHERE counts AND location_count = 0),
		       (SELECT count(*) FROM locations WHERE scanner_id IS NULL), (SELECT count(*) FROM locations WHERE problem IS NOT NULL),
		       (SELECT count(*) FROM deployment_inventory), (SELECT count(*) FROM deployment_inventory WHERE problem)
		FROM certificate_inventory CROSS JOIN LATERAL (SELECT NOT ($1 AND `+revokedUnseen+`) AS counts) x`, r.Params.WithoutRevoked != nil && *r.Params.WithoutRevoked).
		Scan(&out.Total, &out.Expired, &out.Expiring, &out.Revoked, &out.Unowned, &out.LocationUnknown, &out.Locations, &out.LocationProblems,
			&out.Deployments, &out.DeploymentProblems)
	return GetCertificateSummary200JSONResponse(out), err
}

const (
	sightingColumns = `s.source, s.location_id, l.host, l.port, COALESCE(l.dns_name, ''), n.name, s.deployment_id, d.name, i.name, COALESCE(d.place, ''),
		CASE WHEN s.current AND COALESCE(d.in_use, true) THEN COALESCE(l.problem,
			CASE WHEN d.renewal_state IN ('needs_action', 'failed') THEN COALESCE(NULLIF(d.renewal_detail, ''),
				CASE d.renewal_state WHEN 'failed' THEN 'The renewal failed' ELSE 'The renewal waits for someone' END) END) END,
		s.first_seen, s.last_seen, s.current, COALESCE(d.in_use, true)`
	sightingTables = `
		FROM sightings s LEFT JOIN locations l ON l.id = s.location_id LEFT JOIN scanners n ON n.id = l.scanner_id LEFT JOIN integrations i ON i.id = s.integration_id
			LEFT JOIN deployments d ON d.id = s.deployment_id`
)

// scanSighting reads the sightingColumns, and any others after them.
func scanSighting(row pgx.CollectableRow, x *Sighting, more ...any) error {
	var host *string
	var port *int
	err := row.Scan(append([]any{&x.Source, &x.LocationId, &host, &port, &x.DnsName, &x.Scanner, &x.DeploymentId, &x.Location, &x.Integration, &x.Place,
		&x.Problem, &x.FirstSeen, &x.LastSeen, &x.Current, &x.InUse}, more...)...)
	if host != nil {
		where := net.JoinHostPort(*host, strconv.Itoa(*port))
		x.Location = &where
	}
	return err
}

// succeeds is the condition for certificate n to be meant to replace o. An RSA
// and an ECDSA certificate for the same names are often served side by side.
const succeeds = `n.id <> o.id AND names_group(n.id, n.dns_names) = names_group(o.id, o.dns_names)
	AND split_part(n.key_type, ' ', 1) = split_part(o.key_type, ' ', 1)
	AND n.not_after >= o.not_after AND (n.not_after, COALESCE(n.not_before, '-infinity')) > (o.not_after, COALESCE(o.not_before, '-infinity'))
	AND n.revoked_at IS NULL AND n.not_after > now()`

// succession finds what replaces the certificate, and where it has not yet
// replaced an older one.
func (s *Server) succession(ctx context.Context, id uuid.UUID, out *CertificateDetail) error {
	const certificate = `jsonb_build_object('id', c.id, 'name', c.name, 'notAfter', c.not_after, 'status', c.status)`
	err := s.Store.QueryRow(ctx, `
		SELECT `+certificate+` FROM certificates o JOIN certificates n ON `+succeeds+` JOIN certificate_inventory c ON c.id = n.id
		WHERE o.id = $1 ORDER BY c.not_after DESC, c.not_before DESC NULLS LAST, c.id LIMIT 1`, id).Scan(&out.Newer)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	rows, err := s.Store.Query(ctx, `SELECT `+sightingColumns+`, `+certificate+sightingTables+`
			JOIN certificate_inventory c ON c.id = s.certificate_id
		WHERE s.certificate_id IN (SELECT o.id FROM certificates n JOIN certificates o ON `+succeeds+` WHERE n.id = $1)
			AND s.current AND COALESCE(s.location_id, s.deployment_id) IS NOT NULL AND COALESCE(d.in_use, true)
		ORDER BY c.not_after, s.last_seen DESC`, id)
	if err != nil {
		return err
	}
	older, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x OlderSighting, err error) {
		return x, scanSighting(row, &x.Sighting, &x.Certificate)
	})
	out.OlderServed = list(older)
	return err
}

func (s *Server) GetCertificate(ctx context.Context, r GetCertificateRequestObject) (GetCertificateResponseObject, error) {
	var out CertificateDetail
	var ownerID *uuid.UUID
	var ownerName *string
	fields := append(certificateFields(&out.Certificate, &ownerID, &ownerName), &out.Subject, &out.SignatureAlgorithm, &out.Pem, &out.RevokedAt)
	if err := s.Store.QueryRow(ctx, `SELECT `+certificateColumns+`, subject, signature_algorithm, pem, revoked_at
		FROM certificate_inventory WHERE id = $1`, r.Id).Scan(fields...); err != nil {
		return nil, err
	}
	setOwner(&out.Certificate, ownerID, ownerName)
	out.CanSetOwner = identityFrom(ctx).canSetOwner(ownerID)

	rows, err := s.Store.Query(ctx, `SELECT `+sightingColumns+sightingTables+`
		WHERE s.certificate_id = $1 ORDER BY s.current DESC, s.last_seen DESC`, r.Id)
	if err != nil {
		return nil, err
	}
	sightings, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x Sighting, err error) {
		return x, scanSighting(row, &x)
	})
	if err != nil {
		return nil, err
	}
	out.Sightings = list(sightings)
	if err := s.succession(ctx, r.Id, &out); err != nil {
		return nil, err
	}
	err = s.Store.QueryRow(ctx, `
		SELECT jsonb_build_object('requester', r.requester, 'integration', i.name)
		FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id
			LEFT JOIN integrations i ON i.id = CASE WHEN r.moves THEN r.integration_id ELSE m.integration_id END
		WHERE r.certificate_id = $1 ORDER BY r.created_at LIMIT 1`, r.Id).Scan(&out.IssuedHere)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	rows, err = s.Store.Query(ctx, `SELECT `+certificateColumns+` FROM certificate_inventory
		WHERE id <> $1 AND names_group(id, dns_names) = (SELECT names_group(id, dns_names) FROM certificates WHERE id = $1) ORDER BY `+groupOrder, r.Id)
	if err != nil {
		return nil, err
	}
	sameNames, err := pgx.CollectRows(rows, scanCertificate)
	if err != nil {
		return nil, err
	}
	out.SameNames = list(sameNames)
	if out.Renewal, err = s.renewal(ctx, r.Id); err != nil {
		return nil, err
	}
	out.Findings, err = s.findings(ctx, r.Id)
	return GetCertificate200JSONResponse(out), err
}

// canSetOwner is the ownership rule: operators manage any certificate, and
// members manage what their own teams already own. Nobody can claim an
// unowned certificate, because ownership will later allow changing it.
func (i *identity) canSetOwner(current *uuid.UUID) bool {
	if i.Role.atLeast(Operator) {
		return true
	}
	return i.Role.atLeast(Member) && current != nil && slices.Contains(i.Teams, *current)
}

func (s *Server) SetCertificateOwner(ctx context.Context, r SetCertificateOwnerRequestObject) (SetCertificateOwnerResponseObject, error) {
	err := s.change(ctx, "certificate.owner_changed", func(tx pgx.Tx) (string, map[string]any, error) {
		var name, sha string
		var current *uuid.UUID
		var from, to *string
		err := tx.QueryRow(ctx, `SELECT name, COALESCE(sha256, ''), owner_team_id, (SELECT name FROM teams WHERE id = owner_team_id)
			FROM certificates WHERE id = $1 FOR UPDATE`, r.Id).Scan(&name, &sha, &current, &from)
		if err != nil {
			return "", nil, err
		}
		if !identityFrom(ctx).canSetOwner(current) {
			return "", nil, problem(http.StatusForbidden, "not_owner", "Only the owning team, an operator or an admin can change the owner")
		}
		if r.Body.TeamId != nil {
			err := tx.QueryRow(ctx, `SELECT name FROM teams WHERE id = $1 FOR SHARE`, *r.Body.TeamId).Scan(&to)
			if errors.Is(err, pgx.ErrNoRows) {
				return "", nil, problem(http.StatusBadRequest, "unknown_team", "That team does not exist")
			}
			if err != nil {
				return "", nil, err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_certificates SET owner_team_id = $2 WHERE certificate_id = $1`, r.Id, r.Body.TeamId); err != nil {
			return "", nil, err
		}
		_, err = tx.Exec(ctx, `UPDATE certificates SET owner_team_id = $2 WHERE id = $1`, r.Id, r.Body.TeamId)
		return name, map[string]any{"sha256": sha, "from": from, "to": to}, err
	})
	return SetCertificateOwner204Response{}, err
}

func (s *Server) ImportCertificates(ctx context.Context, r ImportCertificatesRequestObject) (ImportCertificatesResponseObject, error) {
	parsed, err := certs.ParsePEM([]byte(r.Body.Pem))
	if err != nil {
		return nil, problem(http.StatusBadRequest, "invalid_certificates", "%v", err)
	}
	// One lock order for everyone, so overlapping imports cannot deadlock.
	slices.SortFunc(parsed, func(a, b *certs.Certificate) int { return strings.Compare(a.SHA256, b.SHA256) })

	out := ImportResult{CertificateIds: []uuid.UUID{}}
	err = s.change(ctx, "certificate.imported", func(tx pgx.Tx) (string, map[string]any, error) {
		var cas []*x509.Certificate
		for _, c := range parsed {
			cas = append(cas, c.X509)
		}
		if err := store.SaveCAs(ctx, tx, cas); err != nil {
			return "", nil, err
		}
		for _, c := range parsed {
			id, added, err := store.SaveCertificate(ctx, tx, c)
			if err != nil {
				return "", nil, err
			}
			if err := store.SaveSighting(ctx, tx, id, "import", nil); err != nil {
				return "", nil, err
			}
			out.CertificateIds = append(out.CertificateIds, id)
			if added {
				out.Added++
			} else {
				out.AlreadyKnown++
			}
		}
		target := parsed[0].Name
		if len(parsed) > 1 {
			target = fmt.Sprintf("%d certificates", len(parsed))
		}
		return target, map[string]any{"added": out.Added, "alreadyKnown": out.AlreadyKnown}, nil
	})
	return ImportCertificates200JSONResponse(out), err
}

func (s *Server) ListLocations(ctx context.Context, r ListLocationsRequestObject) (ListLocationsResponseObject, error) {
	id := identityFrom(ctx)
	q := "%"
	if r.Params.Q != nil {
		q = strings.ToLower(contains(*r.Params.Q))
	}
	const from = ` FROM locations l WHERE l.scanner_id IS NULL AND l.host LIKE $1 AND ($2::boolean IS NULL OR (l.problem IS NOT NULL) = $2)`
	var out LocationPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, q, r.Params.Problem).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `
		SELECT l.id, l.host, l.port, l.problem, l.last_checked_at, l.created_by,
		       COALESCE((SELECT jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'notAfter', c.not_after, 'status', c.status) ORDER BY c.not_after)
		                 FROM sightings s JOIN certificate_inventory c ON c.id = s.certificate_id
		                 WHERE s.location_id = l.id AND s.current), '[]')`+from+`
		ORDER BY l.problem IS NULL, l.host, l.port LIMIT $3 OFFSET $4`, q, r.Params.Problem, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (l Location, err error) {
		var createdBy *uuid.UUID
		err = row.Scan(&l.Id, &l.Host, &l.Port, &l.Problem, &l.LastCheckedAt, &createdBy, &l.Certificates)
		l.CanDelete = id.canDeleteLocation(createdBy)
		switch {
		case l.LastCheckedAt == nil:
			l.Status = LocationStatusPending
		case l.Problem != nil:
			l.Status = LocationStatusProblem
		default:
			l.Status = LocationStatusOk
		}
		return l, err
	})
	out.Items = list(items)
	return ListLocations200JSONResponse(out), err
}

func (s *Server) ListDeployments(ctx context.Context, r ListDeploymentsRequestObject) (ListDeploymentsResponseObject, error) {
	q := "%"
	if r.Params.Q != nil {
		q = strings.ToLower(contains(*r.Params.Q))
	}
	const from = ` FROM deployment_inventory WHERE (lower(name) LIKE $1 OR lower(array_to_string(names, ' ')) LIKE $1 OR lower(integration_name) LIKE $1) AND ($2::boolean IS NULL OR problem = $2)`
	var out DeploymentPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, q, r.Params.Problem).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `
		SELECT id, name, names, ends_at, place, in_use, integration_name, problem, certificates,
		       auto_renews, renewal_state, renewal_detail, renewal_since, renewal_starts_at`+from+`
		ORDER BY problem DESC, in_use DESC, name, id LIMIT $3 OFFSET $4`, q, r.Params.Problem, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d Deployment, err error) {
		return d, row.Scan(&d.Id, &d.Name, &d.Names, &d.EndsAt, &d.Place, &d.InUse, &d.Integration, &d.Problem, &d.Certificates,
			&d.Renewal.Automatic, &d.Renewal.State, &d.Renewal.Detail, &d.Renewal.Since, &d.Renewal.StartsAt)
	})
	out.Items = list(items)
	return ListDeployments200JSONResponse(out), err
}

func (i *identity) canDeleteLocation(createdBy *uuid.UUID) bool {
	return i.Role.atLeast(Operator) || i.Role.atLeast(Member) && createdBy != nil && *createdBy == i.UserID
}

func (s *Server) AddLocations(ctx context.Context, r AddLocationsRequestObject) (AddLocationsResponseObject, error) {
	type endpoint struct {
		host string
		port int
	}
	unique := map[endpoint]bool{}
	for _, text := range r.Body.Endpoints {
		host, port, err := scan.ParseEndpoint(text)
		if err != nil {
			return nil, problem(http.StatusBadRequest, "invalid_endpoint", "%v", err)
		}
		unique[endpoint{host, port}] = true
	}
	var hosts []string
	var ports []int
	for e := range unique {
		hosts = append(hosts, e.host)
		ports = append(ports, e.port)
	}

	var added []string
	err := pgx.BeginFunc(ctx, s.Store, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			INSERT INTO locations (host, port, created_by)
			SELECT host, port, $3 FROM unnest($1::text[], $2::int[]) AS e (host, port) ORDER BY host, port
			ON CONFLICT DO NOTHING RETURNING host || ':' || port`, hosts, ports, identityFrom(ctx).UserID)
		if err != nil {
			return err
		}
		if added, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(added) == 0 {
			return err
		}
		target := added[0]
		if len(added) > 1 {
			target = fmt.Sprintf("%d locations", len(added))
		}
		return store.Audit(ctx, tx, identityFrom(ctx).actor(), "location.added", target, map[string]any{"endpoints": added})
	})
	return AddLocations200JSONResponse{Added: len(added), AlreadyKnown: len(unique) - len(added)}, err
}

func (s *Server) DeleteLocation(ctx context.Context, r DeleteLocationRequestObject) (DeleteLocationResponseObject, error) {
	err := s.change(ctx, "location.removed", func(tx pgx.Tx) (string, map[string]any, error) {
		var host string
		var port int
		var createdBy *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT host, port, created_by FROM locations WHERE id = $1 AND scanner_id IS NULL FOR UPDATE`, r.Id).Scan(&host, &port, &createdBy); err != nil {
			return "", nil, err
		}
		if !identityFrom(ctx).canDeleteLocation(createdBy) {
			return "", nil, problem(http.StatusForbidden, "forbidden", "Only the person who added this, an operator or an admin can remove it")
		}
		_, err := tx.Exec(ctx, `DELETE FROM locations WHERE id = $1`, r.Id)
		return net.JoinHostPort(host, strconv.Itoa(port)), nil, err
	})
	return DeleteLocation204Response{}, err
}

const jobColumns = `id, kind, status, error, created_at, finished_at`

func scanJob(row pgx.CollectableRow) (j Job, err error) {
	return j, row.Scan(&j.Id, &j.Kind, &j.Status, &j.Error, &j.CreatedAt, &j.FinishedAt)
}

func (s *Server) CheckLocation(ctx context.Context, r CheckLocationRequestObject) (CheckLocationResponseObject, error) {
	// Returns the check already waiting for this location if there is one.
	rows, err := s.Store.Query(ctx, `
		INSERT INTO jobs (kind, location_id) SELECT $2, id FROM locations WHERE id = $1 AND scanner_id IS NULL
		ON CONFLICT (location_id) WHERE status IN ('queued', 'running') DO UPDATE SET kind = EXCLUDED.kind
		RETURNING `+jobColumns, r.Id, worker.KindCheckLocation)
	if err != nil {
		return nil, err
	}
	job, err := pgx.CollectExactlyOneRow(rows, scanJob)
	return CheckLocation202JSONResponse(job), err
}

func (s *Server) GetJob(ctx context.Context, r GetJobRequestObject) (GetJobResponseObject, error) {
	rows, err := s.Store.Query(ctx, `SELECT `+jobColumns+` FROM jobs WHERE id = $1`, r.Id)
	if err != nil {
		return nil, err
	}
	job, err := pgx.CollectExactlyOneRow(rows, scanJob)
	return GetJob200JSONResponse(job), err
}
