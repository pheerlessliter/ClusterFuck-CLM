package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/hours"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

// workflowOf joins the workflow of a managed certificate m, or the default one.
const workflowOf = ` JOIN workflows f ON f.id = m.workflow_id OR m.workflow_id IS NULL AND f.is_default `

func queryWorkflows(ctx context.Context, q store.Querier, where string, args ...any) ([]Workflow, error) {
	rows, err := q.Query(ctx, `SELECT f.id, f.name, f.automatic, f.start_days, f.second_person, f.goes_live, f.live_hours, f.admin_only, f.is_default,
		(SELECT count(*) FROM managed_certificates WHERE workflow_id = f.id)
		FROM workflows f `+where+` ORDER BY NOT f.is_default, f.created_at, f.name`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (f Workflow, err error) {
		err = row.Scan(&f.Id, &f.Name, &f.Automatic, &f.StartDays, &f.SecondPerson, &f.GoesLive, &f.LiveHours, &f.AdminOnly, &f.IsDefault, &f.Certificates)
		return f, err
	})
}

func oneWorkflow(ctx context.Context, q store.Querier, id uuid.UUID) (Workflow, error) {
	found, err := queryWorkflows(ctx, q, `WHERE f.id = $1`, id)
	if err != nil {
		return Workflow{}, err
	}
	if len(found) == 0 {
		return Workflow{}, pgx.ErrNoRows
	}
	return found[0], nil
}

func (s *Server) ListWorkflows(ctx context.Context, _ ListWorkflowsRequestObject) (ListWorkflowsResponseObject, error) {
	out, err := queryWorkflows(ctx, s.Store, "")
	return ListWorkflows200JSONResponse(list(out)), err
}

func (s *Server) AddWorkflow(ctx context.Context, r AddWorkflowRequestObject) (AddWorkflowResponseObject, error) {
	out, err := s.saveWorkflow(ctx, "workflow.added", nil, *r.Body)
	return AddWorkflow201JSONResponse(out), err
}

func (s *Server) UpdateWorkflow(ctx context.Context, r UpdateWorkflowRequestObject) (UpdateWorkflowResponseObject, error) {
	out, err := s.saveWorkflow(ctx, "workflow.changed", &r.Id, *r.Body)
	return UpdateWorkflow200JSONResponse(out), err
}

func (s *Server) saveWorkflow(ctx context.Context, action string, id *uuid.UUID, in WorkflowInput) (out Workflow, err error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return out, problem(http.StatusBadRequest, "invalid_request", "Give it a name")
	}
	if in.IsDefault && in.Automatic {
		return out, problem(http.StatusBadRequest, "invalid_workflow", "The default workflow cannot start by itself, or it would renew every certificate that a CA ever issued")
	}
	if !in.Automatic {
		in.StartDays = nil
	}
	if in.LiveHours != nil {
		if err := hours.Hours(*in.LiveHours).Check(); err != nil {
			return out, problem(http.StatusBadRequest, "invalid_hours", "%v", err)
		}
	}
	err = s.change(ctx, action, func(tx pgx.Tx) (string, map[string]any, error) {
		if _, err := tx.Exec(ctx, `LOCK TABLE workflows IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return "", nil, err
		}
		detail := map[string]any{"after": in}
		if id != nil {
			before, err := oneWorkflow(ctx, tx, *id)
			if err != nil {
				return "", nil, err
			}
			if before.IsDefault && !in.IsDefault {
				return "", nil, problem(http.StatusConflict, "is_default", "Make another workflow the default one instead")
			}
			detail["before"] = before
		}
		if in.IsDefault {
			if _, err := tx.Exec(ctx, `UPDATE workflows SET is_default = false WHERE is_default AND id IS DISTINCT FROM $1`, id); err != nil {
				return "", nil, err
			}
		}
		saved := uuid.New()
		if id != nil {
			saved = *id
		}
		if _, err := tx.Exec(ctx, `INSERT INTO workflows (id, name, automatic, start_days, second_person, goes_live, live_hours, admin_only, is_default)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (id) DO UPDATE SET name = $2, automatic = $3, start_days = $4, second_person = $5, goes_live = $6, live_hours = $7, admin_only = $8, is_default = $9`,
			saved, in.Name, in.Automatic, in.StartDays, in.SecondPerson, in.GoesLive, in.LiveHours, in.AdminOnly, in.IsDefault); err != nil {
			return "", nil, err
		}
		// One that waits for its hours looks at the new ones right away.
		if _, err := tx.Exec(ctx, `UPDATE certificate_requests r SET next_try_at = now() FROM managed_certificates m`+workflowOf+`
			WHERE m.id = r.managed_id AND f.id = $1 AND r.status = 'installing' AND r.finished_at IS NULL`, saved); err != nil {
			return "", nil, err
		}
		out, err = oneWorkflow(ctx, tx, saved)
		return in.Name, detail, err
	})
	if violates(err, "workflows_name") {
		return out, problem(http.StatusConflict, "name_taken", "There is already a workflow with this name")
	}
	return out, err
}

func (s *Server) RemoveWorkflow(ctx context.Context, r RemoveWorkflowRequestObject) (RemoveWorkflowResponseObject, error) {
	err := s.change(ctx, "workflow.removed", func(tx pgx.Tx) (string, map[string]any, error) {
		// Nobody can choose it while this is locked.
		if _, err := tx.Exec(ctx, `SELECT FROM workflows WHERE id = $1 FOR UPDATE`, r.Id); err != nil {
			return "", nil, err
		}
		f, err := oneWorkflow(ctx, tx, r.Id)
		if err != nil {
			return "", nil, err
		}
		if f.IsDefault {
			return "", nil, problem(http.StatusConflict, "is_default", "Make another workflow the default one first")
		}
		if f.Certificates > 0 {
			return "", nil, problem(http.StatusConflict, "in_use", "%d certificates use this workflow. Choose another one for them first", f.Certificates)
		}
		_, err = tx.Exec(ctx, `DELETE FROM workflows WHERE id = $1`, r.Id)
		return f.Name, map[string]any{"before": f}, err
	})
	return RemoveWorkflow204Response{}, err
}

// lockWorkflow returns a workflow that someone chooses for a certificate.
func lockWorkflow(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Workflow, error) {
	if _, err := tx.Exec(ctx, `SELECT FROM workflows WHERE id = $1 FOR SHARE`, id); err != nil {
		return Workflow{}, err
	}
	f, err := oneWorkflow(ctx, tx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, problem(http.StatusBadRequest, "unknown_workflow", "That workflow does not exist")
	}
	if err == nil && f.AdminOnly && identityFrom(ctx).Role != Admin {
		return f, problem(http.StatusForbidden, "admin_only", "Only admins can choose this workflow")
	}
	return f, err
}

// setWorkflow changes the workflow of one certificate.
func setWorkflow(ctx context.Context, tx pgx.Tx, id uuid.UUID, f Workflow) (name string, err error) {
	cert, err := getRenewable(ctx, tx, id)
	if err != nil {
		return "", err
	}
	me := identityFrom(ctx)
	if !me.canAutomate(cert.Owner) {
		return "", problem(http.StatusForbidden, "not_owner", "Only the owning team or an admin can change this")
	}
	if cert.AdminOnly && me.Role != Admin {
		return "", problem(http.StatusForbidden, "admin_only", "Only admins can take a certificate out of its workflow")
	}
	// It can always be stopped from starting, even if it can no longer be renewed.
	if f.Automatic || cert.Managed == nil || cert.Current == nil || *cert.Current != id {
		if cert, _, _, err = manage(ctx, tx, id); err != nil {
			return "", err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE managed_certificates SET workflow_id = $2 WHERE certificate_id = $1`, id, f.Id)
	return cert.Name, err
}

func (s *Server) SetCertificateWorkflow(ctx context.Context, r SetCertificateWorkflowRequestObject) (SetCertificateWorkflowResponseObject, error) {
	err := s.change(ctx, "certificate.workflow_chosen", func(tx pgx.Tx) (string, map[string]any, error) {
		f, err := lockWorkflow(ctx, tx, r.Body.WorkflowId)
		if err != nil {
			return "", nil, err
		}
		name, err := setWorkflow(ctx, tx, r.Id, f)
		return name, map[string]any{"workflow": f.Name}, err
	})
	return SetCertificateWorkflow204Response{}, err
}

func (s *Server) UseWorkflowForTeam(ctx context.Context, r UseWorkflowForTeamRequestObject) (UseWorkflowForTeamResponseObject, error) {
	var out UseWorkflowForTeam200JSONResponse
	err := s.change(ctx, "team.workflow_chosen", func(tx pgx.Tx) (string, map[string]any, error) {
		if !identityFrom(ctx).canAutomate(&r.Body.TeamId) {
			return "", nil, problem(http.StatusForbidden, "not_owner", "Only members of the team and admins can change this")
		}
		var team string
		if err := tx.QueryRow(ctx, `SELECT name FROM teams WHERE id = $1`, r.Body.TeamId).Scan(&team); err != nil {
			return "", nil, err
		}
		f, err := lockWorkflow(ctx, tx, r.Id)
		if err != nil {
			return "", nil, err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM certificate_inventory WHERE owner_team_id = $1 AND sha256 IS NOT NULL AND status NOT IN ('expired', 'replaced') ORDER BY id`, r.Body.TeamId)
		if err != nil {
			return "", nil, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return "", nil, err
		}
		for _, id := range ids {
			var why *apiError
			switch _, err := setWorkflow(ctx, tx, id, f); {
			case err == nil:
				out.Changed++
			case errors.As(err, &why): // a rule, so the others can go on
				out.Skipped++
			default:
				return "", nil, err
			}
		}
		return team, map[string]any{"workflow": f.Name, "changed": out.Changed, "skipped": out.Skipped}, nil
	})
	return out, err
}

// progress shows a request on the path of its workflow.
type progress struct {
	Status                              string
	Installs, GoesLive                  bool
	Approved, Begun, Accepted, Uploaded bool
	HasCertificate                      bool
}

func (p progress) steps() []RequestStep {
	path := []WorkflowStep{Start, Approval, Issue, HandOver}
	if p.Installs {
		path = []WorkflowStep{Start, Approval, Issue, GoAhead, Live}
	}
	at, state := 2, RequestStepStateCurrent
	// Once there is a certificate, it needs a yes before it goes live.
	if p.Installs && p.HasCertificate {
		at = 3
		if p.Status != "needs_go_ahead" && (p.GoesLive || p.Accepted && p.Uploaded) {
			at = 4
		}
	}
	switch p.Status {
	case "needs_approval":
		at = 1
	case "issued":
		at = 3
	case "installed":
		at = 5
	case "failed":
		state = RequestStepStateFailed
	case "rejected":
		state = RequestStepStateStopped
		if !p.Begun {
			at = 1
		}
	}
	out := make([]RequestStep, len(path))
	for i, step := range path {
		out[i].Step, out[i].State = step, RequestStepStateAhead
		switch {
		case i == at:
			out[i].State = state
		case i < at && (step == Approval && !p.Approved || step == GoAhead && !p.Accepted):
			out[i].State = RequestStepStateNotNeeded
		case i < at:
			out[i].State = RequestStepStateDone
		}
	}
	return out
}
