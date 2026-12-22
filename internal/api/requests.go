package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
)

func (i *identity) in(team *uuid.UUID) bool {
	return team != nil && slices.Contains(i.Teams, *team)
}

// canApprove is the approval rule: the owning team or an operator, but never
// whoever asked. An admin can still do that in an emergency, with a reason.
func (i *identity) canApprove(owner, requestedBy *uuid.UUID) (may, needsReason bool) {
	may = i.Role.atLeast(Operator) || i.Role.atLeast(Member) && i.in(owner)
	if may && requestedBy != nil && *requestedBy == i.UserID {
		return i.Role == Admin, i.Role == Admin
	}
	return may, false
}

// canGoLive is who may say yes when a platform is about to change. The renewal
// itself is approved by then, so whoever asked for it can do this.
func (i *identity) canGoLive(owner *uuid.UUID) bool {
	return i.Role.atLeast(Operator) || i.Role.atLeast(Member) && i.in(owner)
}

const requestQuery = `
	SELECT r.id, m.names, r.renewal, r.status, r.detail, r.requester, r.decided_by, r.decision_note, i.name, CASE WHEN r.moves THEN r.profile_name ELSE m.profile_name END,
	       m.key_type, r.private_key IS NOT NULL OR r.csr IS NULL AND NOT r.installs, r.created_at, r.finished_at, r.replaces_id, r.certificate_id,
	       m.owner_team_id, t.name, r.requested_by, p.name || ': ' || d.name, r.replacement_id,
	       f.name, r.installs, f.goes_live, r.decided_at IS NOT NULL OR EXISTS (SELECT 1 FROM replacements WHERE id = r.replacement_id AND decided_at IS NOT NULL),
	       r.sent_at IS NOT NULL OR r.started_at IS NOT NULL OR r.change_id IS NOT NULL, r.accepted <> '', r.uploaded_at IS NOT NULL,
	       (SELECT COALESCE(jsonb_agg(jsonb_build_object('name', v.target, 'value', v.value, 'system', v.system,
	               'state', CASE WHEN v.seen_at IS NOT NULL THEN 'public' WHEN v.written_at IS NOT NULL THEN 'written' ELSE 'missing' END) ORDER BY v.target, v.value), '[]')
	           FROM (SELECT d.*, w.name || COALESCE(': ' || NULLIF(d.place, ''), '') AS system FROM dns_records d LEFT JOIN integrations w ON w.id = d.integration_id
	               WHERE d.request_id = r.id AND r.status = 'waiting') v)
	FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id` + workflowOf + `
		LEFT JOIN integrations i ON i.id = CASE WHEN r.moves THEN r.integration_id ELSE m.integration_id END LEFT JOIN teams t ON t.id = m.owner_team_id
		LEFT JOIN deployments d ON d.id = r.deployment_id LEFT JOIN integrations p ON p.id = d.integration_id `

func requestScanner(id *identity) pgx.RowToFunc[CertificateRequest] {
	return func(row pgx.CollectableRow) (r CertificateRequest, err error) {
		var owner, requestedBy *uuid.UUID
		var ownerName *string
		var at progress
		if err := row.Scan(&r.Id, &r.Names, &r.Renewal, &r.Status, &r.Detail, &r.Requester, &r.DecidedBy, &r.DecisionNote, &r.Integration, &r.Profile,
			&r.KeyType, &r.KeyStored, &r.CreatedAt, &r.FinishedAt, &r.Replaces, &r.CertificateId, &owner, &ownerName, &requestedBy, &r.InstallsOn, &r.ReplacementId,
			&r.Workflow, &at.Installs, &at.GoesLive, &at.Approved, &at.Begun, &at.Accepted, &at.Uploaded, &r.DnsRecords); err != nil {
			return r, err
		}
		at.Status, at.HasCertificate = string(r.Status), r.CertificateId != nil
		r.Steps = at.steps()
		if owner != nil {
			r.Owner = &struct {
				Id   uuid.UUID `json:"id"`
				Name string    `json:"name"`
			}{*owner, *ownerName}
		}
		if r.Status == CertificateRequestStatusNeedsApproval {
			r.CanApprove, r.NeedsReason = id.canApprove(owner, requestedBy)
			r.CanWithdraw = requestedBy != nil && *requestedBy == id.UserID
		}
		if r.Status == CertificateRequestStatusNeedsGoAhead {
			r.CanApprove = id.canGoLive(owner)
		}
		return r, nil
	}
}

func oneRequest(ctx context.Context, q store.Querier, id uuid.UUID) (CertificateRequest, error) {
	rows, err := q.Query(ctx, requestQuery+`WHERE r.id = $1`, id)
	if err != nil {
		return CertificateRequest{}, err
	}
	return pgx.CollectExactlyOneRow(rows, requestScanner(identityFrom(ctx)))
}

func (s *Server) GetCertificateRequest(ctx context.Context, r GetCertificateRequestRequestObject) (GetCertificateRequestResponseObject, error) {
	out, err := oneRequest(ctx, s.Store, r.Id)
	return GetCertificateRequest200JSONResponse(out), err
}

func (s *Server) ListCertificateRequests(ctx context.Context, r ListCertificateRequestsRequestObject) (ListCertificateRequestsResponseObject, error) {
	where := `WHERE true`
	if r.Params.Open != nil && *r.Params.Open {
		where = `WHERE r.finished_at IS NULL OR r.status = 'failed' AND (r.renewal OR r.finished_at > now() - interval '7 days')
			AND NOT EXISTS (SELECT 1 FROM certificate_requests later WHERE later.managed_id = r.managed_id AND later.created_at > r.created_at)`
	}
	if r.Params.Single != nil && *r.Params.Single {
		where = strings.Replace(where, "WHERE ", "WHERE r.replacement_id IS NULL AND (", 1) + ")"
	}
	var out CertificateRequestPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*) FROM certificate_requests r `+where).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, requestQuery+where+` ORDER BY r.created_at DESC, r.id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, requestScanner(identityFrom(ctx)))
	out.Items = list(items)
	return ListCertificateRequests200JSONResponse(out), err
}

func (s *Server) issuer(ctx context.Context, id uuid.UUID) (integrations.Issuer, error) {
	ca, err := worker.Issuer(ctx, s.Store, s.Kinds, s.Secrets, id)
	if errors.Is(err, worker.ErrNotIssuing) {
		return nil, problem(http.StatusConflict, "not_issuing", "Requesting certificates is turned off for this integration. An admin can turn it on")
	}
	return ca, err
}

func (s *Server) profiles(ctx context.Context, integration uuid.UUID) ([]integrations.Profile, error) {
	ca, err := s.issuer(ctx, integration)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	profiles, err := ca.Profiles(ctx)
	if err != nil {
		return nil, problem(http.StatusBadGateway, "ca_unavailable", "The CA could not say what can be requested: %v", err)
	}
	return profiles, nil
}

func (s *Server) ListProfiles(ctx context.Context, r ListProfilesRequestObject) (ListProfilesResponseObject, error) {
	profiles, err := s.profiles(ctx, r.Id)
	out := ListProfiles200JSONResponse{}
	for _, p := range profiles {
		fields := []ProfileField{}
		for _, f := range p.Fields {
			fields = append(fields, ProfileField{Name: f.Name, Label: f.Label, Options: list(f.Options), Required: f.Required})
		}
		out = append(out, Profile{Id: p.ID, Name: p.Name, Fields: fields})
	}
	return out, err
}

// readCSR returns nil if there is none, so that a key is made here.
func readCSR(text *string) (*certs.Request, error) {
	if text == nil || strings.TrimSpace(*text) == "" {
		return nil, nil
	}
	csr, err := certs.ParseRequest([]byte(*text))
	if err != nil {
		return nil, problem(http.StatusBadRequest, "invalid_csr", "%v", err)
	}
	return csr, nil
}

func (s *Server) RequestCertificate(ctx context.Context, r RequestCertificateRequestObject) (RequestCertificateResponseObject, error) {
	me, in := identityFrom(ctx), r.Body
	earlier := func() (RequestCertificateResponseObject, error) {
		var id uuid.UUID
		if err := s.Store.QueryRow(ctx, `SELECT id FROM certificate_requests WHERE requested_by = $1 AND idempotency_key = $2`,
			me.UserID, r.Params.IdempotencyKey).Scan(&id); err != nil {
			return nil, err
		}
		out, err := oneRequest(ctx, s.Store, id)
		return RequestCertificate201JSONResponse(out), err
	}
	if r.Params.IdempotencyKey != nil {
		if out, err := earlier(); !errors.Is(err, pgx.ErrNoRows) {
			return out, err
		}
	}
	if !me.in(&in.OwnerTeamId) && !me.Role.atLeast(Operator) {
		return nil, problem(http.StatusForbidden, "not_your_team", "You can only request certificates for a team that you are in")
	}
	csr, err := readCSR(in.Csr)
	if err != nil {
		return nil, err
	}
	keyType := certs.KeyTypes[0]
	if in.KeyType != nil {
		keyType = string(*in.KeyType)
	}
	var names []string
	if csr != nil {
		names, keyType = csr.Names, csr.KeyType
	} else {
		if in.Names != nil {
			names = *in.Names
		}
		if names, err = certs.CleanNames(names); err != nil {
			return nil, problem(http.StatusBadRequest, "invalid_names", "%v", err)
		}
	}
	profiles, err := s.profiles(ctx, in.IntegrationId)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(profiles, func(p integrations.Profile) bool { return p.ID == in.ProfileId })
	if at < 0 {
		return nil, problem(http.StatusBadRequest, "unknown_profile", "The CA does not offer that kind of certificate")
	}
	fields, err := checkFields(profiles[at].Fields, in.Fields)
	if err != nil {
		return nil, err
	}

	var out CertificateRequest
	err = s.change(ctx, "certificate.requested", func(tx pgx.Tx) (string, map[string]any, error) {
		var team string
		err := tx.QueryRow(ctx, `SELECT name FROM teams WHERE id = $1 FOR SHARE`, in.OwnerTeamId).Scan(&team)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil, problem(http.StatusBadRequest, "unknown_team", "That team does not exist")
		}
		if err != nil {
			return "", nil, err
		}
		if in.WorkflowId != nil {
			f, err := lockWorkflow(ctx, tx, *in.WorkflowId)
			if err != nil {
				return "", nil, err
			}
			if f.Automatic && csr != nil {
				return "", nil, problem(http.StatusBadRequest, "invalid_request", "A workflow that starts by itself makes its keys here, so it does not go with your own signing request")
			}
		}
		var managed uuid.UUID
		if err := tx.QueryRow(ctx, `
			INSERT INTO managed_certificates (names, key_type, integration_id, profile, profile_name, fields, workflow_id, owner_team_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
			names, keyType, in.IntegrationId, in.ProfileId, profiles[at].Name, fields, in.WorkflowId, in.OwnerTeamId).Scan(&managed); err != nil {
			return "", nil, err
		}
		out, err = addRequest(ctx, tx, managed, false, true, csr, r.Params.IdempotencyKey)
		return names[0], map[string]any{"names": names, "profile": profiles[at].Name, "owner": team, "ownKey": csr != nil}, err
	})
	if violates(err, "certificate_requests_requested_by_idempotency_key_key") {
		return earlier() // the same request arrived twice at once
	}
	return RequestCertificate201JSONResponse(out), err
}

func checkFields(want []integrations.ProfileField, in *map[string]string) (map[string]string, error) {
	out := map[string]string{}
	if in != nil {
		for name, v := range *in {
			if !slices.ContainsFunc(want, func(f integrations.ProfileField) bool { return f.Name == name }) {
				return nil, problem(http.StatusBadRequest, "invalid_fields", "This kind of certificate has no field called %q", name)
			}
			out[name] = strings.TrimSpace(v)
		}
	}
	for _, f := range want {
		v := out[f.Name]
		if v == "" && f.Required {
			return nil, problem(http.StatusBadRequest, "invalid_fields", "%s is required", f.Label)
		}
		if v != "" && len(f.Options) > 0 && !slices.Contains(f.Options, v) {
			return nil, problem(http.StatusBadRequest, "invalid_fields", "%s must be one of: %s", f.Label, strings.Join(f.Options, ", "))
		}
	}
	return out, nil
}

// addRequest saves a request by whoever is calling. The worker sends it.
func addRequest(ctx context.Context, tx pgx.Tx, managed uuid.UUID, renewal, approved bool, csr *certs.Request, key *string) (CertificateRequest, error) {
	me := identityFrom(ctx)
	status := "needs_approval"
	if approved {
		status = "queued"
	}
	var text, publicKey *string
	if csr != nil {
		text, publicKey = &csr.PEM, &csr.PublicKey
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `
		INSERT INTO certificate_requests (managed_id, renewal, status, requested_by, requester, idempotency_key, csr, public_key, replaces_id, installs, deployment_id)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, m.certificate_id, d.id IS NOT NULL, d.id
		-- With your own key, it cannot be installed where the platform makes the key.
		FROM managed_certificates m LEFT JOIN deployments d ON $7::text IS NULL AND d.id = install_target(m.certificate_id)
		WHERE m.id = $1 RETURNING id`,
		managed, renewal, status, me.UserID, me.actor(), key, text, publicKey).Scan(&id)
	if violates(err, "certificate_requests_one_open") {
		return CertificateRequest{}, problem(http.StatusConflict, "in_progress", "A renewal of this certificate is already in progress")
	}
	if err != nil {
		return CertificateRequest{}, err
	}
	return oneRequest(ctx, tx, id)
}

// renewable is what is known about renewing one certificate.
type renewable struct {
	Name         string
	DNSNames     []string
	KeyType      string
	Owner        *uuid.UUID
	Managed      *uuid.UUID
	Current      *uuid.UUID // the newest certificate with these names
	Workflow     uuid.UUID
	Integration  *uuid.UUID // the CA that can renew it
	CAName       *string    // the CA that has it, even if it cannot
	KeyStored    bool
	InstallsOn   *string
	SecondPerson bool
	AdminOnly    bool
	Waits        bool // it is not installed yet, and Current is still in use
}

func getRenewable(ctx context.Context, q store.Querier, id uuid.UUID) (r renewable, err error) {
	rows, err := q.Query(ctx, `
		SELECT c.name, c.dns_names, c.key_type, c.owner_team_id, m.id, m.certificate_id, f.id,
			ca.id, (SELECT i.name FROM sightings s JOIN integrations i ON i.id = s.integration_id
				WHERE s.certificate_id = c.id AND s.external_id IS NOT NULL ORDER BY i.settings ? $2 DESC LIMIT 1),
			EXISTS (SELECT 1 FROM certificate_requests WHERE certificate_id = c.id AND private_key IS NOT NULL),
			(SELECT i.name || ': ' || d.name FROM deployments d JOIN integrations i ON i.id = d.integration_id WHERE d.id = install_target(c.id)),
			f.second_person, f.admin_only,
			EXISTS (SELECT 1 FROM certificate_requests WHERE certificate_id = c.id AND installs AND status <> 'installed' AND replaces_id = m.certificate_id)
		FROM certificates c
		LEFT JOIN managed_certificates m ON m.id = COALESCE(
			(SELECT id FROM managed_certificates WHERE certificate_id = c.id),
			(SELECT managed_id FROM certificate_requests WHERE c.id IN (certificate_id, replaces_id) ORDER BY created_at DESC LIMIT 1))`+workflowOf+`
		LEFT JOIN LATERAL (
			SELECT i.id FROM sightings s JOIN integrations i ON i.id = s.integration_id
			WHERE s.certificate_id = c.id AND s.external_id IS NOT NULL AND i.enabled AND i.settings ->> $2 = $3
				AND (m.integration_id IS NULL OR m.integration_id = i.id)
			LIMIT 1) ca ON true
		WHERE c.id = $1`, id, integrations.IssuingSetting, integrations.IssuingOn)
	if err != nil {
		return r, err
	}
	return pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[renewable])
}

func (r renewable) names() ([]string, error) {
	names := append([]string{}, r.DNSNames...)
	if slices.Contains(names, strings.ToLower(r.Name)) || len(names) == 0 {
		names = append([]string{r.Name}, names...)
	}
	return certs.CleanNames(names)
}

// unavailable says why it cannot be renewed from here.
func (r renewable) unavailable(id uuid.UUID) string {
	if r.Waits {
		return "It is not installed yet. Its renewal is on the page of the certificate that it replaces"
	}
	if r.Current != nil && *r.Current != id {
		return "A newer certificate already replaced this one"
	}
	if r.Integration == nil {
		if r.CAName != nil {
			return "Requesting certificates is not turned on for " + *r.CAName
		}
		return "It did not come from a CA that is connected here"
	}
	if _, err := r.names(); err != nil {
		return "It has no hostname, or more names than can be requested here"
	}
	return ""
}

func (s *Server) renewal(ctx context.Context, id uuid.UUID) (out CertificateRenewal, err error) {
	r, err := getRenewable(ctx, s.Store, id)
	if err != nil {
		return out, err
	}
	me := identityFrom(ctx)
	out.Reason = r.unavailable(id)
	out.Available = out.Reason == ""
	newest := r.Current == nil || *r.Current == id
	if !newest && !r.Waits {
		out.NewerId = r.Current
	}
	if out.Workflow, err = oneWorkflow(ctx, s.Store, r.Workflow); err != nil {
		return out, err
	}
	out.InstallsOn = r.InstallsOn
	out.CanChange = me.canAutomate(r.Owner) && (!r.AdminOnly || me.Role == Admin)
	out.NeedsApproval = r.SecondPerson || !me.in(r.Owner)
	out.KeyStored = r.KeyStored
	out.CanGetKey = r.KeyStored && me.canGetKey(r.Owner)
	if r.Managed == nil || !newest {
		return out, nil
	}
	rows, err := s.Store.Query(ctx, requestQuery+`WHERE r.managed_id = $1 ORDER BY r.created_at DESC LIMIT 1`, *r.Managed)
	if err != nil {
		return out, err
	}
	latest, err := pgx.CollectExactlyOneRow(rows, requestScanner(me))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if latest.Status != CertificateRequestStatusIssued && latest.Status != CertificateRequestStatusInstalled {
		out.Request = &latest
	}
	return out, err
}

func (i *identity) canAutomate(owner *uuid.UUID) bool {
	return i.Role == Admin || i.Role.atLeast(Member) && i.in(owner)
}

// canGetKey leaves out even admins. They can join the team, which is audited.
func (i *identity) canGetKey(owner *uuid.UUID) bool {
	return i.Role.atLeast(Member) && i.in(owner)
}

// manage returns the record that renewals of a certificate belong to, making
// it if this is the first.
func manage(ctx context.Context, tx pgx.Tx, id uuid.UUID) (r renewable, managed uuid.UUID, names []string, err error) {
	if _, err := tx.Exec(ctx, `SELECT FROM certificates WHERE id = $1 FOR UPDATE`, id); err != nil {
		return r, managed, nil, err
	}
	if r, err = getRenewable(ctx, tx, id); err != nil {
		return r, managed, nil, err
	}
	if why := r.unavailable(id); why != "" {
		return r, managed, nil, problem(http.StatusConflict, "not_renewable", "%s", why)
	}
	if names, err = r.names(); err != nil {
		return r, managed, nil, err
	}
	if r.Managed != nil {
		return r, *r.Managed, names, nil
	}
	keyType := r.KeyType
	if !slices.Contains(certs.KeyTypes, keyType) {
		keyType = certs.KeyTypes[0]
	}
	err = tx.QueryRow(ctx, `INSERT INTO managed_certificates (names, key_type, integration_id, owner_team_id, certificate_id)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`, names, keyType, r.Integration, r.Owner, id).Scan(&managed)
	return r, managed, names, err
}

func (s *Server) RenewCertificate(ctx context.Context, r RenewCertificateRequestObject) (RenewCertificateResponseObject, error) {
	csr, err := readCSR(r.Body.Csr)
	if err != nil {
		return nil, err
	}
	var out CertificateRequest
	err = s.change(ctx, "certificate.renewal_requested", func(tx pgx.Tx) (string, map[string]any, error) {
		cert, managed, names, err := manage(ctx, tx, r.Id)
		if err != nil {
			return "", nil, err
		}
		if csr != nil {
			a, b := slices.Sorted(slices.Values(names)), slices.Sorted(slices.Values(csr.Names))
			if !slices.Equal(a, b) {
				return "", nil, problem(http.StatusBadRequest, "invalid_csr", "The names in the signing request are not the same as in the certificate")
			}
		}
		approved := identityFrom(ctx).in(cert.Owner) && !cert.SecondPerson
		out, err = addRequest(ctx, tx, managed, true, approved, csr, nil)
		return names[0], map[string]any{"needsApproval": !approved, "ownKey": csr != nil}, err
	})
	return RenewCertificate201JSONResponse(out), err
}

func (s *Server) DecideCertificateRequest(ctx context.Context, r DecideCertificateRequestRequestObject) (DecideCertificateRequestResponseObject, error) {
	me := identityFrom(ctx)
	reason := ""
	if r.Body.Reason != nil {
		reason = strings.TrimSpace(*r.Body.Reason)
	}
	var now string
	if err := s.Store.QueryRow(ctx, `SELECT status FROM certificate_requests WHERE id = $1`, r.Id).Scan(&now); err != nil {
		return nil, err
	}
	if now == "needs_go_ahead" {
		out, err := s.goAhead(ctx, r.Id, r.Body.Approve, reason)
		return DecideCertificateRequest200JSONResponse(out), err
	}
	action := "certificate.request_rejected"
	if r.Body.Approve {
		action = "certificate.request_approved"
	}
	var out CertificateRequest
	err := s.change(ctx, action, func(tx pgx.Tx) (string, map[string]any, error) {
		var status, requester string
		var requestedBy, owner *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT r.status, r.requester, r.requested_by, m.owner_team_id
			FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id WHERE r.id = $1 FOR UPDATE OF r`, r.Id).
			Scan(&status, &requester, &requestedBy, &owner); err != nil {
			return "", nil, err
		}
		if status != "needs_approval" {
			return "", nil, problem(http.StatusConflict, "already_decided", "This request no longer waits for approval")
		}
		may, needsReason := me.canApprove(owner, requestedBy)
		mine := requestedBy != nil && *requestedBy == me.UserID
		switch {
		case r.Body.Approve && !may && mine:
			return "", nil, problem(http.StatusForbidden, "own_request", "Someone else has to approve your request")
		case !may && !(mine && !r.Body.Approve):
			return "", nil, problem(http.StatusForbidden, "not_approver", "Only the owning team or an operator can decide this")
		case r.Body.Approve && needsReason && reason == "":
			return "", nil, problem(http.StatusBadRequest, "reason_required", "Give a reason for approving your own request. The other admins are alerted")
		}
		override := r.Body.Approve && needsReason
		next, finished := "queued", (*time.Time)(nil)
		if !r.Body.Approve {
			now := time.Now()
			next, finished = "rejected", &now
		}
		if _, err := tx.Exec(ctx, `UPDATE certificate_requests SET status = $2, decided_by = $3, decided_at = now(), decision_note = $4, override = $5,
			finished_at = $6, next_try_at = now() WHERE id = $1`, r.Id, next, me.actor(), reason, override, finished); err != nil {
			return "", nil, err
		}
		var err error
		out, err = oneRequest(ctx, tx, r.Id)
		if err != nil {
			return "", nil, err
		}
		return out.Names[0], map[string]any{"requester": requester, "reason": reason, "override": override}, nil
	})
	return DecideCertificateRequest200JSONResponse(out), err
}

// goAhead answers the question that a platform, or the worker, has about an
// installation.
func (s *Server) goAhead(ctx context.Context, id uuid.UUID, yes bool, reason string) (out CertificateRequest, err error) {
	me := identityFrom(ctx)
	action := "certificate.go_ahead_refused"
	if yes {
		action = "certificate.go_ahead_given"
	}
	err = s.change(ctx, action, func(tx pgx.Tx) (string, map[string]any, error) {
		var status, question string
		var owner *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT r.status, r.detail, m.owner_team_id
			FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id WHERE r.id = $1 FOR UPDATE OF r`, id).
			Scan(&status, &question, &owner); err != nil {
			return "", nil, err
		}
		if status != "needs_go_ahead" {
			return "", nil, problem(http.StatusConflict, "already_decided", "This request no longer waits for an answer")
		}
		if !me.canGoLive(owner) {
			return "", nil, problem(http.StatusForbidden, "not_approver", "Only the owning team or an operator can decide this")
		}
		change := `UPDATE certificate_requests SET status = 'rejected', detail = '', decided_by = $2, decision_note = $3,
			finished_at = now(), step_at = now() WHERE id = $1`
		args := []any{id, me.actor(), reason}
		if yes {
			change = `UPDATE certificate_requests SET status = CASE WHEN certificate_id IS NULL THEN 'preparing' ELSE 'installing' END,
				detail = '', accepted = $2, step_at = now(), next_try_at = now() WHERE id = $1`
			args = []any{id, question}
		}
		if _, err := tx.Exec(ctx, change, args...); err != nil {
			return "", nil, err
		}
		out, err = oneRequest(ctx, tx, id)
		if err != nil {
			return "", nil, err
		}
		return out.Names[0], map[string]any{"question": question, "reason": reason}, nil
	})
	return out, err
}

func (s *Server) GetPrivateKey(ctx context.Context, r GetPrivateKeyRequestObject) (GetPrivateKeyResponseObject, error) {
	var out KeyBundle
	err := s.change(ctx, "certificate.private_key_read", func(tx pgx.Tx) (string, map[string]any, error) {
		cert, err := getRenewable(ctx, tx, r.Id)
		if err != nil {
			return "", nil, err
		}
		if !identityFrom(ctx).canGetKey(cert.Owner) {
			return "", nil, problem(http.StatusForbidden, "not_owner", "Only members of the owning team can get the private key")
		}
		var request uuid.UUID
		var sealed []byte
		err = tx.QueryRow(ctx, `SELECT r.id, r.private_key, c.pem, r.chain FROM certificate_requests r JOIN certificates c ON c.id = r.certificate_id
			WHERE c.id = $1 AND r.private_key IS NOT NULL`, r.Id).Scan(&request, &sealed, &out.Certificate, &out.Chain)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil, problem(http.StatusNotFound, "no_key", "The private key of this certificate is not kept here")
		}
		if err != nil {
			return "", nil, err
		}
		if s.Secrets == nil {
			return "", nil, problem(http.StatusConflict, "no_master_key", "Set CLM_MASTER_KEY_FILE on the server to read stored keys")
		}
		key, err := s.Secrets.Open(sealed, request.String())
		out.PrivateKey = string(key)
		return cert.Name, nil, err
	})
	return GetPrivateKey200JSONResponse(out), err
}

// canIssue tells whether settings let people request certificates.
func canIssue(settings map[string]string) bool {
	return settings[integrations.IssuingSetting] == integrations.IssuingOn
}
