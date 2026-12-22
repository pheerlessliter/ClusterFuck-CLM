package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

func (s *Server) ListIssuers(ctx context.Context, _ ListIssuersRequestObject) (ListIssuersResponseObject, error) {
	rows, err := s.Store.Query(ctx, `SELECT count(*), issuer FROM certificate_inventory WHERE sha256 IS NOT NULL AND status NOT IN ('expired', 'replaced')
		GROUP BY issuer ORDER BY count(*) DESC, issuer`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Issuer])
	return ListIssuers200JSONResponse(list(out)), err
}

// candidate is a certificate in the scope of a replacement.
type candidate struct {
	ID       uuid.UUID
	Owner    *uuid.UUID
	Team     *string
	Managed  *uuid.UUID
	KeyType  string
	CA       *uuid.UUID // the CA that can renew it
	Installs bool
	Strict   bool // its workflow wants a second person
	Names    []string
	Skip     string // why it cannot be replaced
}

// candidates finds everything in scope, those that end first at the front. The
// rules are the same as for renewing a single certificate, except that another
// CA does not need to know the current one.
func candidates(ctx context.Context, q store.Querier, in ReplacementScope) ([]candidate, error) {
	rows, err := q.Query(ctx, `
		SELECT c.id, c.owner_team_id, c.owner_name, m.id, c.key_type, ca.id, target.id IS NOT NULL, f.second_person, c.name, c.dns_names,
			m.certificate_id IS NOT NULL AND m.certificate_id <> c.id,
			EXISTS (SELECT 1 FROM certificate_requests r WHERE r.certificate_id = c.id AND r.installs AND r.status <> 'installed' AND r.replaces_id = m.certificate_id),
			target.id IS NULL AND EXISTS (SELECT 1 FROM certificates n WHERE md5(n.name_key) = md5(c.name_key) AND n.id <> c.id
				AND (n.not_before, n.id) > (c.not_before, c.id) AND n.revoked_at IS NULL AND n.not_after > now())
		FROM certificate_inventory c
		LEFT JOIN managed_certificates m ON m.id = COALESCE(
			(SELECT id FROM managed_certificates WHERE certificate_id = c.id),
			(SELECT managed_id FROM certificate_requests WHERE c.id IN (certificate_id, replaces_id) ORDER BY created_at DESC LIMIT 1))`+workflowOf+`
		LEFT JOIN LATERAL (
			SELECT i.id FROM sightings s JOIN integrations i ON i.id = s.integration_id
			WHERE s.certificate_id = c.id AND s.external_id IS NOT NULL AND i.enabled AND i.settings ->> $4 = $5
				AND (m.integration_id IS NULL OR m.integration_id = i.id)
			LIMIT 1) ca ON true
		CROSS JOIN LATERAL (SELECT install_target(c.id) AS id) target
		WHERE c.issuer = ANY ($1) AND c.sha256 IS NOT NULL AND c.status NOT IN ('expired', 'replaced') AND c.not_after > now()
			AND ($2::timestamptz IS NULL OR c.not_before < $2) AND (NOT $3 OR c.location_count > 0)
		ORDER BY c.not_after, c.id`,
		in.Issuers, in.IssuedBefore, in.InUseOnly != nil && *in.InUseOnly, integrations.IssuingSetting, integrations.IssuingOn)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (c candidate, err error) {
		var r renewable
		var moved, waits, newer bool
		if err := row.Scan(&c.ID, &c.Owner, &c.Team, &c.Managed, &c.KeyType, &c.CA, &c.Installs, &c.Strict, &r.Name, &r.DNSNames, &moved, &waits, &newer); err != nil {
			return c, err
		}
		names, bad := r.names()
		c.Names = names
		switch {
		case waits:
			c.Skip = "It is itself a renewal that is not installed yet"
		case moved || newer:
			c.Skip = "There is a newer certificate with the same names, which has to be installed"
		case bad != nil:
			c.Skip = "It has no hostname, or more names than can be requested here"
		case c.CA == nil && in.IntegrationId == nil:
			c.Skip = "It did not come from a connected CA that may renew it"
		}
		return c, nil
	})
}

func summarize(all []candidate, me *identity) ReplacementPreview {
	out := ReplacementPreview{Teams: []string{}, Skipped: []SkippedCount{}}
	for _, c := range all {
		if c.Skip != "" {
			i := slices.IndexFunc(out.Skipped, func(s SkippedCount) bool { return s.Reason == c.Skip })
			if i < 0 {
				i = len(out.Skipped)
				out.Skipped = append(out.Skipped, SkippedCount{Reason: c.Skip})
			}
			out.Skipped[i].Count++
			continue
		}
		out.Total++
		if c.Installs {
			out.Installed++
		} else {
			out.Manual++
		}
		if c.Team != nil && !slices.Contains(out.Teams, *c.Team) {
			out.Teams = append(out.Teams, *c.Team)
		}
		out.NeedsApproval = out.NeedsApproval || c.Strict || !me.in(c.Owner)
	}
	slices.Sort(out.Teams)
	return out
}

func (s *Server) PreviewReplacement(ctx context.Context, r PreviewReplacementRequestObject) (PreviewReplacementResponseObject, error) {
	all, err := candidates(ctx, s.Store, *r.Body)
	return PreviewReplacement200JSONResponse(summarize(all, identityFrom(ctx))), err
}

func (s *Server) StartReplacement(ctx context.Context, r StartReplacementRequestObject) (StartReplacementResponseObject, error) {
	me, in := identityFrom(ctx), r.Body
	scope := ReplacementScope{Issuers: in.Issuers, IssuedBefore: in.IssuedBefore, InUseOnly: in.InUseOnly, IntegrationId: in.IntegrationId}
	note := strings.TrimSpace(in.Note)
	if note == "" {
		return nil, problem(http.StatusBadRequest, "invalid_request", "Say why")
	}
	profile, profileName, fields := "", "", map[string]string{}
	if in.IntegrationId != nil {
		if in.ProfileId == nil {
			return nil, problem(http.StatusBadRequest, "unknown_profile", "Choose the kind of certificate")
		}
		profiles, err := s.profiles(ctx, *in.IntegrationId)
		if err != nil {
			return nil, err
		}
		at := slices.IndexFunc(profiles, func(p integrations.Profile) bool { return p.ID == *in.ProfileId })
		if at < 0 {
			return nil, problem(http.StatusBadRequest, "unknown_profile", "The CA does not offer that kind of certificate")
		}
		profile, profileName = profiles[at].ID, profiles[at].Name
		if fields, err = checkFields(profiles[at].Fields, in.Fields); err != nil {
			return nil, err
		}
	}
	var out Replacement
	err := s.change(ctx, "replacement.requested", func(tx pgx.Tx) (string, map[string]any, error) {
		// Two at once could otherwise take on the same certificates.
		if _, err := tx.Exec(ctx, `LOCK TABLE replacements IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return "", nil, err
		}
		var busy bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replacements WHERE issuers && $1 AND status IN ('needs_approval', 'running', 'paused'))`,
			in.Issuers).Scan(&busy); err != nil {
			return "", nil, err
		}
		if busy {
			return "", nil, problem(http.StatusConflict, "in_progress", "A replacement for this issuer is already under way. Stop that one first")
		}
		all, err := candidates(ctx, tx, scope)
		if err != nil {
			return "", nil, err
		}
		sum := summarize(all, me)
		if sum.Total == 0 {
			return "", nil, problem(http.StatusConflict, "nothing_to_replace", "There is nothing that can be replaced")
		}
		if sum.Total != in.Expected {
			return "", nil, problem(http.StatusConflict, "changed", "This would replace %d certificates now, not %d. Look at the preview again", sum.Total, in.Expected)
		}
		status := "running"
		if sum.NeedsApproval {
			status = "needs_approval"
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `INSERT INTO replacements (issuers, note, moves, integration_id, profile, profile_name, fields, status, requested_by, requester)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
			in.Issuers, note, in.IntegrationId != nil, in.IntegrationId, profile, profileName, fields, status, me.UserID, me.actor()).Scan(&id); err != nil {
			return "", nil, err
		}
		batch := &pgx.Batch{}
		for i, c := range all {
			if c.Skip != "" {
				batch.Queue(`INSERT INTO replacement_items (replacement_id, position, certificate_id, skipped) VALUES ($1, $2, $3, $4)`, id, i, c.ID, c.Skip)
				continue
			}
			keyType := c.KeyType
			if !slices.Contains(certs.KeyTypes, keyType) {
				keyType = certs.KeyTypes[0]
			}
			// Without its own CA, integration_id stays empty until it has moved.
			batch.Queue(`WITH made AS (
					INSERT INTO managed_certificates (names, key_type, integration_id, owner_team_id, certificate_id)
					SELECT $4, $5, $6, $7, $3::uuid WHERE $8::uuid IS NULL RETURNING id)
				INSERT INTO replacement_items (replacement_id, position, certificate_id, managed_id)
				SELECT $1, $2, $3::uuid, COALESCE($8::uuid, (SELECT id FROM made))`, id, i, c.ID, c.Names, keyType, c.CA, c.Owner, c.Managed)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return "", nil, err
		}
		out, err = oneReplacement(ctx, tx, id)
		return strings.Join(in.Issuers, ", "), map[string]any{"certificates": sum.Total, "note": note, "target": out.Target, "needsApproval": sum.NeedsApproval}, err
	})
	return StartReplacement201JSONResponse(out), err
}

const replacementQuery = `
	SELECT p.id, p.issuers, p.note, CASE WHEN p.moves THEN COALESCE(i.name, 'A CA that was removed') || ': ' || p.profile_name END, p.status, p.detail,
		p.requester, p.decided_by, p.decision_note, p.created_at, p.finished_at, p.requested_by,
		(SELECT COALESCE(jsonb_object_agg(state, n), '{}') FROM (SELECT state, count(*) AS n FROM replacement_progress WHERE replacement_id = p.id GROUP BY state) s),
		(SELECT COALESCE(jsonb_agg(jsonb_build_object('question', detail, 'count', n) ORDER BY n DESC, detail), '[]') FROM (
			SELECT r.detail, count(*) AS n FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id
			WHERE r.replacement_id = p.id AND r.status = 'needs_go_ahead' AND ($1 OR m.owner_team_id = ANY ($2)) GROUP BY r.detail) q)
	FROM replacements p LEFT JOIN integrations i ON i.id = p.integration_id `

// goesLiveFor tells whose go-ahead someone can give: everyone's, or that of teams.
func (i *identity) goesLiveFor() (all bool, teams []uuid.UUID) {
	if !i.Role.atLeast(Member) {
		return false, []uuid.UUID{}
	}
	return i.Role.atLeast(Operator), append([]uuid.UUID{}, i.Teams...)
}

func queryReplacements(ctx context.Context, q store.Querier, rest string, args ...any) ([]Replacement, error) {
	me := identityFrom(ctx)
	all, teams := me.goesLiveFor()
	rows, err := q.Query(ctx, replacementQuery+rest, append([]any{all, teams}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (p Replacement, err error) {
		var requestedBy *uuid.UUID
		var counts map[string]int
		var questions []byte
		if err := row.Scan(&p.Id, &p.Issuers, &p.Note, &p.Target, &p.Status, &p.Detail, &p.Requester, &p.DecidedBy, &p.DecisionNote,
			&p.CreatedAt, &p.FinishedAt, &requestedBy, &counts, &questions); err != nil {
			return p, err
		}
		c := &p.Counts
		c.Pending, c.Working, c.NeedsGoAhead, c.Failed = counts["pending"], counts["working"], counts["needs_go_ahead"], counts["failed"]
		c.StillServed, c.NotSeen, c.Done, c.Skipped = counts["still_served"], counts["not_seen"], counts["done"], counts["skipped"]
		if p.Status == ReplacementStatusNeedsApproval {
			p.CanApprove, p.NeedsReason = me.canApprove(nil, requestedBy)
		}
		p.CanControl = me.canControl(requestedBy)
		return p, json.Unmarshal(questions, &p.Questions)
	})
}

func (i *identity) canControl(requestedBy *uuid.UUID) bool {
	return i.Role.atLeast(Operator) || i.Role.atLeast(Member) && requestedBy != nil && *requestedBy == i.UserID
}

func oneReplacement(ctx context.Context, q store.Querier, id uuid.UUID) (Replacement, error) {
	found, err := queryReplacements(ctx, q, `WHERE p.id = $3`, id)
	if err != nil {
		return Replacement{}, err
	}
	if len(found) == 0 {
		return Replacement{}, pgx.ErrNoRows
	}
	return found[0], nil
}

func (s *Server) GetReplacement(ctx context.Context, r GetReplacementRequestObject) (GetReplacementResponseObject, error) {
	out, err := oneReplacement(ctx, s.Store, r.Id)
	return GetReplacement200JSONResponse(out), err
}

func (s *Server) ListReplacements(ctx context.Context, r ListReplacementsRequestObject) (ListReplacementsResponseObject, error) {
	where := `WHERE true`
	if r.Params.Open != nil && *r.Params.Open {
		where = `WHERE p.status IN ('needs_approval', 'running', 'paused') OR p.status = 'finished' AND p.finished_at > now() - interval '7 days'
			AND EXISTS (SELECT 1 FROM replacement_progress x WHERE x.replacement_id = p.id AND x.state = 'failed')`
	}
	var out ReplacementPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*) FROM replacements p `+where).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	items, err := queryReplacements(ctx, s.Store, where+` ORDER BY p.created_at DESC, p.id LIMIT $3 OFFSET $4`, limit, offset)
	out.Items = list(items)
	return ListReplacements200JSONResponse(out), err
}

func (s *Server) ListReplacementCertificates(ctx context.Context, r ListReplacementCertificatesRequestObject) (ListReplacementCertificatesResponseObject, error) {
	const from = ` FROM replacement_progress WHERE replacement_id = $1 AND ($2::text IS NULL OR state = $2)`
	var out ReplacementCertificatePage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, r.Id, r.Params.State).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `SELECT certificate_id, name, not_after, owner_name, state, detail, new_id`+from+`
		ORDER BY array_position(ARRAY['failed', 'needs_go_ahead', 'still_served', 'not_seen', 'working', 'pending', 'skipped', 'done'], state), position
		LIMIT $3 OFFSET $4`, r.Id, r.Params.State, limit, offset)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c ReplacementCertificate, err error) {
		err = row.Scan(&c.CertificateId, &c.Name, &c.NotAfter, &c.Owner, &c.State, &c.Detail, &c.NewId)
		return c, err
	})
	out.Items = list(items)
	return ListReplacementCertificates200JSONResponse(out), err
}

// changeReplacement locks a replacement, lets f change it, and audits that.
func (s *Server) changeReplacement(ctx context.Context, id uuid.UUID, action string,
	f func(tx pgx.Tx, status string, requestedBy *uuid.UUID) (map[string]any, error)) (out Replacement, err error) {
	err = s.change(ctx, action, func(tx pgx.Tx) (string, map[string]any, error) {
		var status string
		var requestedBy *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT status, requested_by FROM replacements WHERE id = $1 FOR UPDATE`, id).Scan(&status, &requestedBy); err != nil {
			return "", nil, err
		}
		detail, err := f(tx, status, requestedBy)
		if err != nil {
			return "", nil, err
		}
		out, err = oneReplacement(ctx, tx, id)
		return strings.Join(out.Issuers, ", "), detail, err
	})
	return out, err
}

func (s *Server) DecideReplacement(ctx context.Context, r DecideReplacementRequestObject) (DecideReplacementResponseObject, error) {
	me := identityFrom(ctx)
	reason := ""
	if r.Body.Reason != nil {
		reason = strings.TrimSpace(*r.Body.Reason)
	}
	action, next := "replacement.rejected", "rejected"
	if r.Body.Approve {
		action, next = "replacement.approved", "running"
	}
	out, err := s.changeReplacement(ctx, r.Id, action, func(tx pgx.Tx, status string, requestedBy *uuid.UUID) (map[string]any, error) {
		if status != "needs_approval" {
			return nil, problem(http.StatusConflict, "already_decided", "This no longer waits for approval")
		}
		may, needsReason := me.canApprove(nil, requestedBy)
		mine := requestedBy != nil && *requestedBy == me.UserID
		switch {
		case !r.Body.Approve && mine:
		case !may:
			return nil, problem(http.StatusForbidden, "not_approver", "An operator who did not ask for it has to decide this")
		case r.Body.Approve && needsReason && reason == "":
			return nil, problem(http.StatusBadRequest, "reason_required", "Give a reason for approving your own request. The other admins are alerted")
		}
		override := r.Body.Approve && needsReason
		_, err := tx.Exec(ctx, `UPDATE replacements SET status = $2, decided_by = $3, decision_note = $4, override = $5, decided_at = now(), resumed_at = now(),
			finished_at = CASE WHEN $2 = 'rejected' THEN now() END WHERE id = $1`, r.Id, next, me.actor(), reason, override)
		return map[string]any{"reason": reason, "override": override}, err
	})
	return DecideReplacement200JSONResponse(out), err
}

func (s *Server) ControlReplacement(ctx context.Context, r ControlReplacementRequestObject) (ControlReplacementResponseObject, error) {
	me := identityFrom(ctx)
	action := string(r.Body.Action)
	past := map[string]string{"pause": "paused", "resume": "resumed", "stop": "stopped", "retry": "retried"}[action]
	out, err := s.changeReplacement(ctx, r.Id, "replacement."+past, func(tx pgx.Tx, status string, requestedBy *uuid.UUID) (map[string]any, error) {
		if !me.canControl(requestedBy) {
			return nil, problem(http.StatusForbidden, "not_allowed", "Only operators and whoever started this can do that")
		}
		from := map[string][]string{"pause": {"running"}, "resume": {"paused"}, "stop": {"running", "paused"}, "retry": {"running", "paused", "finished"}}[action]
		if !slices.Contains(from, status) {
			return nil, problem(http.StatusConflict, "not_possible", "That is not possible, because it is %s", strings.ReplaceAll(status, "_", " "))
		}
		if action == "retry" {
			if _, err := tx.Exec(ctx, `UPDATE replacement_items i SET request_id = NULL FROM replacement_progress p
				WHERE i.replacement_id = $1 AND p.replacement_id = $1 AND p.position = i.position AND p.state = 'failed'`, r.Id); err != nil {
				return nil, err
			}
		}
		set := map[string]string{
			"pause":  `status = 'paused', detail = $2`,
			"resume": `status = 'running', detail = left($2, 0), resumed_at = now()`,
			"stop":   `status = 'stopped', detail = $2, finished_at = now()`,
			"retry":  `status = 'running', detail = left($2, 0), resumed_at = now(), finished_at = NULL`,
		}[action]
		_, err := tx.Exec(ctx, `UPDATE replacements SET `+set+` WHERE id = $1`, r.Id, fmt.Sprintf("%s %s it.", me.actor(), past))
		return nil, err
	})
	return ControlReplacement200JSONResponse(out), err
}

func (s *Server) GoAheadReplacement(ctx context.Context, r GoAheadReplacementRequestObject) (GoAheadReplacementResponseObject, error) {
	all, teams := identityFrom(ctx).goesLiveFor()
	out, err := s.changeReplacement(ctx, r.Id, "replacement.go_ahead_given", func(tx pgx.Tx, _ string, _ *uuid.UUID) (map[string]any, error) {
		tag, err := tx.Exec(ctx, `UPDATE certificate_requests r SET accepted = r.detail, detail = '', step_at = now(), next_try_at = now(),
				status = CASE WHEN r.certificate_id IS NULL THEN 'preparing' ELSE 'installing' END
			FROM managed_certificates m WHERE m.id = r.managed_id AND r.replacement_id = $1 AND r.status = 'needs_go_ahead' AND r.detail = $2
				AND ($3 OR m.owner_team_id = ANY ($4))`, r.Id, r.Body.Question, all, teams)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			return nil, problem(http.StatusConflict, "already_decided", "Nothing that you can answer still asks this")
		}
		return map[string]any{"question": r.Body.Question, "certificates": tag.RowsAffected()}, nil
	})
	return GoAheadReplacement200JSONResponse(out), err
}
