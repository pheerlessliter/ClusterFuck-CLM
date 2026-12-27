package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

func (s *Server) ListIntegrationKinds(context.Context, ListIntegrationKindsRequestObject) (ListIntegrationKindsResponseObject, error) {
	out := ListIntegrationKinds200JSONResponse{}
	for _, k := range s.Kinds {
		kind := IntegrationKind{Id: k.ID, Name: k.Name, Category: IntegrationKindCategory(k.Category), Description: k.Description, Alerts: k.Alerts, DefaultSyncMinutes: int(math.Ceil(worker.DefaultSync(k, s.Sync).Minutes())), Fields: []IntegrationField{}, Permissions: []IntegrationPermission{}, Apis: []IntegrationAPI{}}
		for _, p := range k.Permissions {
			kind.Permissions = append(kind.Permissions, IntegrationPermission{Name: p.Name, Why: p.Why, When: p.When})
		}
		for _, a := range k.APIs {
			kind.Apis = append(kind.Apis, IntegrationAPI{Name: a.Name, Version: a.Version})
		}
		for _, f := range k.Fields {
			if f.Make != nil {
				continue
			}
			kind.Fields = append(kind.Fields, IntegrationField{
				Name: f.Name, Label: f.Label, Help: f.Help, Secret: f.Secret, Optional: f.Optional, Lines: f.Lines, Options: list(f.Options),
			})
		}
		out = append(out, kind)
	}
	return out, nil
}

const integrationQuery = `
	SELECT i.id, i.kind, i.name, i.enabled, i.settings, i.sync_minutes, CASE WHEN i.enabled THEN i.next_sync_at END, i.last_sync_at, i.last_success_at, i.problem,
	       EXISTS (SELECT 1 FROM jobs WHERE integration_id = i.id AND status IN ('queued', 'running'))
	           OR i.enabled AND i.next_sync_at <= now(),
	       (SELECT count(DISTINCT certificate_id)::int FROM sightings WHERE integration_id = i.id AND current),
	       (SELECT count(*)::int FROM domain_validations WHERE integration_id = i.id) + (SELECT count(*)::int FROM log_watches WHERE integration_id = i.id),
	       (SELECT count(*)::int FROM deployments WHERE integration_id = i.id)
	FROM integrations i `

func scanIntegration(row pgx.CollectableRow) (i Integration, err error) {
	err = row.Scan(&i.Id, &i.Kind, &i.Name, &i.Enabled, &i.Settings, &i.SyncMinutes, &i.NextSyncAt, &i.LastSyncAt, &i.LastSuccessAt, &i.Problem,
		&i.Syncing, &i.CertificateCount, &i.DomainCount, &i.DeploymentCount)
	i.CanIssue = i.Enabled && canIssue(i.Settings)
	return i, err
}

func (s *Server) ListIntegrations(ctx context.Context, _ ListIntegrationsRequestObject) (ListIntegrationsResponseObject, error) {
	rows, err := s.Store.Query(ctx, integrationQuery+`ORDER BY lower(i.name)`)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, scanIntegration)
	return ListIntegrations200JSONResponse(list(items)), err
}

func (s *Server) kind(id string) (integrations.Kind, error) {
	if s.Secrets == nil {
		return integrations.Kind{}, problem(http.StatusConflict, "no_master_key", "Set CLM_MASTER_KEY_FILE on the server first, so that credentials can be stored encrypted")
	}
	i := slices.IndexFunc(s.Kinds, func(k integrations.Kind) bool { return k.ID == id })
	if i < 0 {
		return integrations.Kind{}, problem(http.StatusBadRequest, "unknown_kind", "There is no integration of that kind")
	}
	return s.Kinds[i], nil
}

// prepare validates settings and seals the secret ones.
func (s *Server) prepare(k integrations.Kind, id uuid.UUID, in, old map[string]string) (settings map[string]string, sealed []byte, err error) {
	settings, secret, err := k.Split(in, old)
	if err != nil {
		return nil, nil, problem(http.StatusBadRequest, "invalid_settings", "%v", err)
	}
	all := map[string]string{}
	for _, m := range []map[string]string{settings, secret} {
		for name, v := range m {
			all[name] = v
		}
	}
	if _, err := k.Connect(all); err != nil {
		return nil, nil, problem(http.StatusBadRequest, "invalid_settings", "%v", err)
	}
	plain, err := json.Marshal(secret)
	if err != nil {
		return nil, nil, err
	}
	return settings, s.Secrets.Seal(plain, id.String()), nil
}

func nameTaken(err error) error {
	if violates(err, "integrations_name_key") {
		return problem(http.StatusConflict, "name_taken", "An integration with that name already exists")
	}
	return err
}

func (s *Server) CreateIntegration(ctx context.Context, r CreateIntegrationRequestObject) (CreateIntegrationResponseObject, error) {
	k, err := s.kind(r.Body.Kind)
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	settings, sealed, err := s.prepare(k, id, r.Body.Settings, nil)
	if err != nil {
		return nil, err
	}
	var out Integration
	err = s.change(ctx, "integration.created", func(tx pgx.Tx) (string, map[string]any, error) {
		if _, err := tx.Exec(ctx, `INSERT INTO integrations (id, kind, name, settings, secrets, sync_minutes) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, k.ID, r.Body.Name, settings, sealed, r.Body.SyncMinutes); err != nil {
			return "", nil, nameTaken(err)
		}
		out, err = oneIntegration(ctx, tx, id)
		return r.Body.Name, map[string]any{"kind": k.ID, "settings": settings, "syncMinutes": r.Body.SyncMinutes}, err
	})
	return CreateIntegration201JSONResponse(out), err
}

func oneIntegration(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Integration, error) {
	rows, err := tx.Query(ctx, integrationQuery+`WHERE i.id = $1`, id)
	if err != nil {
		return Integration{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanIntegration)
}

func (s *Server) UpdateIntegration(ctx context.Context, r UpdateIntegrationRequestObject) (UpdateIntegrationResponseObject, error) {
	var out Integration
	err := s.change(ctx, "integration.changed", func(tx pgx.Tx) (string, map[string]any, error) {
		var kindID string
		var sealed []byte
		if err := tx.QueryRow(ctx, `SELECT kind, secrets FROM integrations WHERE id = $1 FOR UPDATE`, r.Id).Scan(&kindID, &sealed); err != nil {
			return "", nil, err
		}
		k, err := s.kind(kindID)
		if err != nil {
			return "", nil, err
		}
		// If the master key has changed, the old secrets are lost, and
		// entering new ones here is how to recover.
		old := map[string]string{}
		if plain, err := s.Secrets.Open(sealed, r.Id.String()); err == nil {
			if err := json.Unmarshal(plain, &old); err != nil {
				return "", nil, err
			}
		}
		settings, sealed, err := s.prepare(k, r.Id, r.Body.Settings, old)
		if err != nil {
			return "", nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE integrations SET name = $2, enabled = $3, settings = $4, secrets = $5, sync_minutes = $6, next_sync_at = now() WHERE id = $1`,
			r.Id, r.Body.Name, r.Body.Enabled, settings, sealed, r.Body.SyncMinutes); err != nil {
			return "", nil, nameTaken(err)
		}
		changed := []string{}
		for _, f := range k.Fields {
			if f.Secret && strings.TrimSpace(r.Body.Settings[f.Name]) != "" {
				changed = append(changed, f.Label)
			}
		}
		out, err = oneIntegration(ctx, tx, r.Id)
		return r.Body.Name, map[string]any{"enabled": r.Body.Enabled, "settings": settings, "syncMinutes": r.Body.SyncMinutes, "secretsReplaced": changed}, err
	})
	return UpdateIntegration200JSONResponse(out), err
}

func (s *Server) DeleteIntegration(ctx context.Context, r DeleteIntegrationRequestObject) (DeleteIntegrationResponseObject, error) {
	err := s.change(ctx, "integration.deleted", func(tx pgx.Tx) (name string, _ map[string]any, err error) {
		if err := store.ForgetLogged(ctx, tx, r.Id, nil); err != nil {
			return "", nil, err
		}
		err = tx.QueryRow(ctx, `DELETE FROM integrations WHERE id = $1 RETURNING name`, r.Id).Scan(&name)
		if err != nil {
			return "", nil, err
		}
		return name, nil, store.RemoveUnreported(ctx, tx)
	})
	return DeleteIntegration204Response{}, err
}

func (s *Server) SyncIntegration(ctx context.Context, r SyncIntegrationRequestObject) (SyncIntegrationResponseObject, error) {
	var enabled bool
	if err := s.Store.QueryRow(ctx, `SELECT enabled FROM integrations WHERE id = $1`, r.Id).Scan(&enabled); err != nil {
		return nil, err
	}
	if !enabled {
		return nil, problem(http.StatusConflict, "disabled", "This integration is turned off")
	}
	rows, err := s.Store.Query(ctx, `
		INSERT INTO jobs (kind, integration_id) SELECT $2, id FROM integrations WHERE id = $1
		ON CONFLICT (integration_id) WHERE status IN ('queued', 'running') DO UPDATE SET kind = EXCLUDED.kind
		RETURNING `+jobColumns, r.Id, worker.KindSyncIntegration)
	if err != nil {
		return nil, err
	}
	job, err := pgx.CollectExactlyOneRow(rows, scanJob)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return SyncIntegration202JSONResponse(job), err
}

func (s *Server) ListZones(ctx context.Context, r ListZonesRequestObject) (ListZonesResponseObject, error) {
	q := "%"
	if r.Params.Q != nil {
		q = strings.ToLower(contains(*r.Params.Q))
	}
	const from = ` FROM zone_inventory WHERE (name LIKE $1 OR lower(integration_name) LIKE $1 OR lower(place) LIKE $1 OR lower(public_provider) LIKE $1)
		AND ($2::text IS NULL OR status = $2)`
	var out ZonePage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, q, r.Params.Status).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `SELECT id, name, integration_name, place, status, nameservers,
		public_nameservers, public_provider, checked_at`+from+`
		ORDER BY array_position('{undelegated,elsewhere,unknown,in_use}', status), name, integration_name, id LIMIT $3 OFFSET $4`,
		q, r.Params.Status, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (z Zone, err error) {
		var public []string
		var provider *string
		var checked *time.Time
		err = row.Scan(&z.Id, &z.Name, &z.Integration, &z.Place, &z.Status, &z.Nameservers, &public, &provider, &checked)
		if checked != nil {
			z.Public = &ZonePublic{Nameservers: list(public), Provider: *provider, CheckedAt: *checked}
			if z.Status == Undelegated {
				// Those of the zone above it say nothing about this one.
				z.Public.Nameservers, z.Public.Provider = []string{}, ""
			}
		}
		return z, err
	})
	out.Items = list(items)
	return ListZones200JSONResponse(out), err
}

func (s *Server) ListDomains(ctx context.Context, r ListDomainsRequestObject) (ListDomainsResponseObject, error) {
	q := "%"
	if r.Params.Q != nil {
		q = strings.ToLower(contains(*r.Params.Q))
	}
	const from = ` FROM domain_inventory WHERE (domain LIKE $1 OR lower(provider) LIKE $1 OR lower(place) LIKE $1) AND ($2::text IS NULL OR status = $2)`
	var out DomainPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, q, r.Params.Status).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `SELECT id, domain, integration_name, status, method, valid_until,
		zone, provider, nameservers, dns_integration, place`+from+`
		ORDER BY valid_until NULLS LAST, domain, id LIMIT $3 OFFSET $4`, q, r.Params.Status, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d Domain, err error) {
		var zone, provider *string
		var dns DomainDns
		err = row.Scan(&d.Id, &d.Name, &d.Integration, &d.Status, &d.Method, &d.ValidUntil,
			&zone, &provider, &dns.Nameservers, &dns.Integration, &dns.Place)
		if zone != nil {
			dns.Zone, dns.Provider = *zone, *provider
			d.Dns = &dns
		}
		return d, err
	})
	out.Items = list(items)
	return ListDomains200JSONResponse(out), err
}
