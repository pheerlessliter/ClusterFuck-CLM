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
	status, owner_team_id, owner_name, location_count, first_seen`

func certificateFields(c *Certificate, ownerID **uuid.UUID, ownerName **string) []any {
	return []any{&c.Id, &c.Sha256, &c.Reported, &c.Name, &c.DnsNames, &c.Issuer, &c.Serial, &c.NotBefore, &c.NotAfter, &c.KeyType,
		&c.Status, ownerID, ownerName, &c.LocationCount, &c.FirstSeen}
}

func setOwner(c *Certificate, id *uuid.UUID, name *string) {
	if id != nil {
		c.Owner = &struct {
			Id   uuid.UUID `json:"id"`
			Name string    `json:"name"`
		}{*id, *name}
	}
}

func (s *Server) ListCertificates(ctx context.Context, r ListCertificatesRequestObject) (ListCertificatesResponseObject, error) {
	p := r.Params
	where := []string{"true"}
	args := []any{}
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
	order := "not_after, id"
	if p.Sort != nil {
		switch *p.Sort {
		case ListCertificatesParamsSortMinusNotAfter:
			order = "not_after DESC, id"
		case ListCertificatesParamsSortName:
			order = "lower(name), not_after, id"
		case ListCertificatesParamsSortMinusFirstSeen:
			order = "first_seen DESC, id"
		}
	}
	from := ` FROM certificate_inventory WHERE ` + strings.Join(where, " AND ")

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
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Certificate, err error) {
		var ownerID *uuid.UUID
		var ownerName *string
		err = row.Scan(certificateFields(&c, &ownerID, &ownerName)...)
		setOwner(&c, ownerID, ownerName)
		return c, err
	})
	out.Items = list(items)
	return ListCertificates200JSONResponse(out), err
}

func (s *Server) GetCertificateSummary(ctx context.Context, _ GetCertificateSummaryRequestObject) (GetCertificateSummaryResponseObject, error) {
	var out CertificateSummary
	err := s.Store.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE status = 'expired'), count(*) FILTER (WHERE status = 'expiring'), count(*) FILTER (WHERE status = 'revoked'),
		       count(*) FILTER (WHERE owner_team_id IS NULL), count(*) FILTER (WHERE location_count = 0),
		       (SELECT count(*) FROM locations WHERE scanner_id IS NULL), (SELECT count(*) FROM locations WHERE problem IS NOT NULL),
		       (SELECT count(*) FROM deployment_inventory), (SELECT count(*) FROM deployment_inventory WHERE problem)
		FROM certificate_inventory`).
		Scan(&out.Total, &out.Expired, &out.Expiring, &out.Revoked, &out.Unowned, &out.LocationUnknown, &out.Locations, &out.LocationProblems,
			&out.Deployments, &out.DeploymentProblems)
	return GetCertificateSummary200JSONResponse(out), err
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

	rows, err := s.Store.Query(ctx, `
		SELECT s.source, s.location_id, l.host, l.port, COALESCE(l.dns_name, ''), n.name, s.deployment_id, d.name, i.name, s.first_seen, s.last_seen, s.current, COALESCE(d.in_use, true)
		FROM sightings s LEFT JOIN locations l ON l.id = s.location_id LEFT JOIN scanners n ON n.id = l.scanner_id LEFT JOIN integrations i ON i.id = s.integration_id
			LEFT JOIN deployments d ON d.id = s.deployment_id
		WHERE s.certificate_id = $1 ORDER BY s.current DESC, s.last_seen DESC`, r.Id)
	if err != nil {
		return nil, err
	}
	sightings, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x Sighting, err error) {
		var host *string
		var port *int
		err = row.Scan(&x.Source, &x.LocationId, &host, &port, &x.DnsName, &x.Scanner, &x.DeploymentId, &x.Location, &x.Integration, &x.FirstSeen, &x.LastSeen, &x.Current, &x.InUse)
		if host != nil {
			where := net.JoinHostPort(*host, strconv.Itoa(*port))
			x.Location = &where
		}
		return x, err
	})
	if err != nil {
		return nil, err
	}
	out.Sightings = list(sightings)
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
	const from = ` FROM deployment_inventory WHERE (name LIKE $1 OR lower(array_to_string(names, ' ')) LIKE $1 OR lower(integration_name) LIKE $1) AND ($2::boolean IS NULL OR problem = $2)`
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
