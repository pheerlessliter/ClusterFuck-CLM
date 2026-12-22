package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/auth"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

func (s *Server) GetMeta(context.Context, GetMetaRequestObject) (GetMetaResponseObject, error) {
	out := GetMeta200JSONResponse{Version: s.Version}
	if s.SSO != nil {
		out.Sso = &s.SSO.Name
	}
	return out, nil
}

func (s *Server) SignIn(ctx context.Context, r SignInRequestObject) (SignInResponseObject, error) {
	client, _ := ctx.Value(clientKey).(string)
	key := strings.ToLower(r.Body.Username) + "|" + client
	if s.signIns.Blocked(key) {
		return nil, problem(http.StatusTooManyRequests, "too_many_attempts", "Too many failed attempts. Try again in a few minutes")
	}

	var userID uuid.UUID
	var username, hash string
	var disabled bool
	err := s.Store.QueryRow(ctx, `SELECT id, username, password_hash, disabled FROM users WHERE lower(username) = lower($1)`,
		strings.ReplaceAll(r.Body.Username, "\x00", "")).Scan(&userID, &username, &hash, &disabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !auth.CheckPassword(hash, r.Body.Password) || disabled {
		s.signIns.Fail(key)
		// An unknown name is not recorded: people type passwords into the wrong box.
		if username == "" {
			username = "unknown user"
		}
		if err := store.Audit(ctx, s.Store, username, "session.failed", "sign-in", map[string]any{"client": client}); err != nil {
			return nil, err
		}
		return nil, problem(http.StatusUnauthorized, "bad_credentials", "The username or password is wrong")
	}
	s.signIns.Reset(key)

	secret, sessionHash := auth.NewSecret("")
	err = pgx.BeginFunc(ctx, s.Store, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + $3::interval)`,
			sessionHash, userID, sessionLife); err != nil {
			return err
		}
		return store.Audit(ctx, tx, username, "session.started", "sign-in", map[string]any{"client": client})
	})
	if err != nil {
		return nil, err
	}
	id, err := s.fromSession(ctx, secret)
	if err != nil {
		return nil, err
	}
	if id == nil {
		return nil, errSignedOut
	}
	me, err := s.me(ctx, id)
	if err != nil {
		return nil, err
	}
	return SignIn200JSONResponse{Body: me, Headers: SignIn200ResponseHeaders{SetCookie: s.cookie(secret, sessionLife)}}, nil
}

func (s *Server) cookie(value string, life time.Duration) *string {
	c := http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", HttpOnly: true, Secure: s.SecureCookies,
		SameSite: http.SameSiteStrictMode, MaxAge: int(life.Seconds()),
	}
	if value == "" {
		c.MaxAge = -1
	}
	out := c.String()
	return &out
}

func (s *Server) SignOut(ctx context.Context, _ SignOutRequestObject) (SignOutResponseObject, error) {
	id := identityFrom(ctx)
	if id.SessionHash == nil {
		return nil, errTokenUse
	}
	if _, err := s.Store.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, id.SessionHash); err != nil {
		return nil, err
	}
	return SignOut204Response{Headers: SignOut204ResponseHeaders{SetCookie: s.cookie("", 0)}}, nil
}

func (s *Server) GetMe(ctx context.Context, _ GetMeRequestObject) (GetMeResponseObject, error) {
	me, err := s.me(ctx, identityFrom(ctx))
	return GetMe200JSONResponse(me), err
}

func (s *Server) me(ctx context.Context, id *identity) (Me, error) {
	rows, err := s.Store.Query(ctx, `SELECT id, name FROM teams WHERE id = ANY($1) ORDER BY lower(name)`, id.Teams)
	if err != nil {
		return Me{}, err
	}
	teams, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (t TeamRef, err error) {
		return t, row.Scan(&t.Id, &t.Name)
	})
	if err != nil {
		return Me{}, err
	}
	var sso bool
	err = s.Store.QueryRow(ctx, `SELECT sso_subject IS NOT NULL FROM users WHERE id = $1`, id.UserID).Scan(&sso)
	return Me{Id: id.UserID, Username: id.Username, DisplayName: id.DisplayName, Role: id.Role, Teams: list(teams), Sso: sso}, err
}

// list makes an empty result encode as [] and not null.
func list[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

func (s *Server) ChangePassword(ctx context.Context, r ChangePasswordRequestObject) (ChangePasswordResponseObject, error) {
	id := identityFrom(ctx)
	if id.SessionHash == nil {
		return nil, errTokenUse
	}
	key := "password|" + id.UserID.String()
	if s.signIns.Blocked(key) {
		return nil, problem(http.StatusTooManyRequests, "too_many_attempts", "Too many failed attempts. Try again in a few minutes")
	}
	var hash string
	if err := s.Store.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, id.UserID).Scan(&hash); err != nil {
		return nil, err
	}
	if !auth.CheckPassword(hash, r.Body.CurrentPassword) {
		s.signIns.Fail(key)
		return nil, problem(http.StatusBadRequest, "wrong_password", "Your current password is wrong")
	}
	newHash := auth.HashPassword(r.Body.NewPassword)
	err := s.change(ctx, "user.password_changed", func(tx pgx.Tx) (string, map[string]any, error) {
		if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, id.UserID, newHash); err != nil {
			return "", nil, err
		}
		_, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, id.UserID, id.SessionHash)
		return id.Username, nil, err
	})
	return ChangePassword204Response{}, err
}

const tokenColumns = `id, name, role, created_at, expires_at, last_used_at`

func scanToken(row pgx.CollectableRow) (t ApiToken, err error) {
	return t, row.Scan(&t.Id, &t.Name, &t.Role, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt)
}

func (s *Server) ListTokens(ctx context.Context, _ ListTokensRequestObject) (ListTokensResponseObject, error) {
	rows, err := s.Store.Query(ctx, `SELECT `+tokenColumns+` FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC`, identityFrom(ctx).UserID)
	if err != nil {
		return nil, err
	}
	tokens, err := pgx.CollectRows(rows, scanToken)
	return ListTokens200JSONResponse(list(tokens)), err
}

func (s *Server) CreateToken(ctx context.Context, r CreateTokenRequestObject) (CreateTokenResponseObject, error) {
	id := identityFrom(ctx)
	if id.SessionHash == nil {
		return nil, errTokenUse
	}
	if !id.Role.atLeast(r.Body.Role) {
		return nil, problem(http.StatusForbidden, "forbidden", "A token cannot have a higher role than you")
	}
	secret, hash := auth.NewSecret(tokenPrefix)
	out := NewApiToken{Secret: secret}
	err := s.change(ctx, "token.created", func(tx pgx.Tx) (string, map[string]any, error) {
		rows, err := tx.Query(ctx, `INSERT INTO api_tokens (user_id, name, token_hash, role, expires_at)
			VALUES ($1, $2, $3, $4, now() + make_interval(days => $5)) RETURNING `+tokenColumns,
			id.UserID, r.Body.Name, hash, r.Body.Role, r.Body.ExpiresInDays)
		if err != nil {
			return "", nil, err
		}
		out.Token, err = pgx.CollectExactlyOneRow(rows, scanToken)
		return r.Body.Name, map[string]any{"role": r.Body.Role, "expiresAt": out.Token.ExpiresAt}, err
	})
	return CreateToken201JSONResponse(out), err
}

func (s *Server) DeleteToken(ctx context.Context, r DeleteTokenRequestObject) (DeleteTokenResponseObject, error) {
	err := s.change(ctx, "token.revoked", func(tx pgx.Tx) (name string, _ map[string]any, err error) {
		err = tx.QueryRow(ctx, `DELETE FROM api_tokens WHERE id = $1 AND user_id = $2 RETURNING name`, r.Id, identityFrom(ctx).UserID).Scan(&name)
		return name, nil, err
	})
	return DeleteToken204Response{}, err
}

const teamQuery = `
	SELECT t.id, t.name, t.sso_group,
	       (SELECT count(*)::int FROM certificates WHERE owner_team_id = t.id),
	       COALESCE((SELECT jsonb_agg(jsonb_build_object('id', u.id, 'displayName', u.display_name, 'viaGroup', m.user_id IS NULL) ORDER BY lower(u.display_name))
	                 FROM users u LEFT JOIN team_members m ON m.team_id = t.id AND m.user_id = u.id
	                 WHERE m.user_id IS NOT NULL OR lower(t.sso_group) = ANY (u.sso_groups)), '[]')
	FROM teams t `

func scanTeam(row pgx.CollectableRow) (t Team, err error) {
	return t, row.Scan(&t.Id, &t.Name, &t.SsoGroup, &t.CertificateCount, &t.Members)
}

func (s *Server) ListTeams(ctx context.Context, _ ListTeamsRequestObject) (ListTeamsResponseObject, error) {
	rows, err := s.Store.Query(ctx, teamQuery+`ORDER BY lower(t.name)`)
	if err != nil {
		return nil, err
	}
	teams, err := pgx.CollectRows(rows, scanTeam)
	return ListTeams200JSONResponse(list(teams)), err
}

func (s *Server) CreateTeam(ctx context.Context, r CreateTeamRequestObject) (CreateTeamResponseObject, error) {
	team, err := s.saveTeam(ctx, "team.created", nil, *r.Body)
	return CreateTeam201JSONResponse(team), err
}

func (s *Server) UpdateTeam(ctx context.Context, r UpdateTeamRequestObject) (UpdateTeamResponseObject, error) {
	team, err := s.saveTeam(ctx, "team.changed", &r.Id, *r.Body)
	return UpdateTeam200JSONResponse(team), err
}

func (s *Server) saveTeam(ctx context.Context, action string, id *uuid.UUID, in TeamInput) (team Team, err error) {
	err = s.change(ctx, action, func(tx pgx.Tx) (string, map[string]any, error) {
		sql, args := `INSERT INTO teams (name, sso_group) VALUES ($1, NULLIF(trim($2), '')) RETURNING id`, []any{in.Name, in.SsoGroup}
		if id != nil {
			sql, args = `UPDATE teams SET name = $1, sso_group = NULLIF(trim($2), '') WHERE id = $3 RETURNING id`, []any{in.Name, in.SsoGroup, *id}
		}
		var teamID uuid.UUID
		if err := tx.QueryRow(ctx, sql, args...).Scan(&teamID); err != nil {
			if violates(err, "teams_name_key") {
				return "", nil, problem(http.StatusConflict, "name_taken", "A team with that name already exists")
			}
			return "", nil, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM team_members WHERE team_id = $1`, teamID); err != nil {
			return "", nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO team_members (team_id, user_id) SELECT DISTINCT $1::uuid, unnest($2::uuid[])`, teamID, in.MemberIds); err != nil {
			if violates(err, "team_members_user_id_fkey") {
				return "", nil, problem(http.StatusBadRequest, "unknown_user", "One of those users does not exist")
			}
			return "", nil, err
		}
		rows, err := tx.Query(ctx, teamQuery+`WHERE t.id = $1`, teamID)
		if err != nil {
			return "", nil, err
		}
		team, err = pgx.CollectExactlyOneRow(rows, scanTeam)
		names := []string{}
		for _, m := range team.Members {
			names = append(names, m.DisplayName)
		}
		detail := map[string]any{"members": names}
		if team.SsoGroup != nil {
			detail["group"] = *team.SsoGroup
		}
		return team.Name, detail, err
	})
	return team, err
}

func (s *Server) DeleteTeam(ctx context.Context, r DeleteTeamRequestObject) (DeleteTeamResponseObject, error) {
	err := s.change(ctx, "team.deleted", func(tx pgx.Tx) (name string, _ map[string]any, err error) {
		err = tx.QueryRow(ctx, `DELETE FROM teams WHERE id = $1 RETURNING name`, r.Id).Scan(&name)
		if violates(err, "certificates_owner_team_id_fkey") || violates(err, "managed_certificates_owner_team_id_fkey") {
			err = problem(http.StatusConflict, "team_owns_certificates", "This team still owns certificates. Move them to another team first")
		}
		return name, nil, err
	})
	return DeleteTeam204Response{}, err
}

const userColumns = `id, username, display_name, role, disabled, created_at, sso_subject IS NOT NULL,
	(SELECT a.role FROM user_access a WHERE a.user_id = users.id)`

func scanUser(row pgx.CollectableRow) (u User, err error) {
	return u, row.Scan(&u.Id, &u.Username, &u.DisplayName, &u.Role, &u.Disabled, &u.CreatedAt, &u.Sso, &u.EffectiveRole)
}

// oneUser is for after a change. RETURNING would still see the old role in
// user_access.
func oneUser(ctx context.Context, tx pgx.Tx, id uuid.UUID) (User, error) {
	rows, err := tx.Query(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id)
	if err != nil {
		return User{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanUser)
}

func (s *Server) ListUsers(ctx context.Context, _ ListUsersRequestObject) (ListUsersResponseObject, error) {
	rows, err := s.Store.Query(ctx, `SELECT `+userColumns+` FROM users ORDER BY lower(username)`)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, scanUser)
	return ListUsers200JSONResponse(list(users)), err
}

func (s *Server) CreateUser(ctx context.Context, r CreateUserRequestObject) (CreateUserResponseObject, error) {
	hash := auth.HashPassword(r.Body.Password)
	var user User
	err := s.change(ctx, "user.created", func(tx pgx.Tx) (string, map[string]any, error) {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `INSERT INTO users (username, display_name, role, password_hash)
			VALUES ($1, $2, $3, $4) RETURNING id`, r.Body.Username, r.Body.DisplayName, r.Body.Role, hash).Scan(&id)
		if violates(err, "users_username_key") {
			err = problem(http.StatusConflict, "name_taken", "That username is already in use")
		}
		if err != nil {
			return "", nil, err
		}
		user, err = oneUser(ctx, tx, id)
		return user.Username, map[string]any{"role": user.Role}, err
	})
	return CreateUser201JSONResponse(user), err
}

func (s *Server) UpdateUser(ctx context.Context, r UpdateUserRequestObject) (UpdateUserResponseObject, error) {
	var hash *string
	detail := map[string]any{}
	if r.Body.Password != nil {
		h := auth.HashPassword(*r.Body.Password)
		hash = &h
		detail["passwordReset"] = true
	}
	if r.Body.Role != nil {
		detail["role"] = *r.Body.Role
	}
	if r.Body.Disabled != nil {
		detail["disabled"] = *r.Body.Disabled
	}
	if r.Body.DisplayName != nil {
		detail["displayName"] = *r.Body.DisplayName
	}
	var user User
	err := s.change(ctx, "user.changed", func(tx pgx.Tx) (string, map[string]any, error) {
		// Taken in a fixed order so that two admins demoting each other at
		// the same moment cannot leave nobody in charge.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE role = 'admin' ORDER BY id FOR UPDATE`); err != nil {
			return "", nil, err
		}
		var id uuid.UUID
		err := tx.QueryRow(ctx, `UPDATE users SET
				display_name = COALESCE($2, display_name), role = COALESCE($3, role),
				disabled = COALESCE($4, disabled), password_hash = COALESCE($5, password_hash)
			WHERE id = $1 RETURNING id`, r.Id, r.Body.DisplayName, r.Body.Role, r.Body.Disabled, hash).Scan(&id)
		if err != nil {
			return "", nil, err
		}
		if user, err = oneUser(ctx, tx, id); err != nil {
			return "", nil, err
		}
		if user.Sso && hash != nil {
			return "", nil, problem(http.StatusConflict, "sso_user", "This person signs in through single sign-on and has no password here")
		}
		var admins int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled`).Scan(&admins); err != nil {
			return "", nil, err
		}
		if admins == 0 {
			return "", nil, problem(http.StatusConflict, "last_admin", "There has to be at least one active admin")
		}
		if user.Disabled || hash != nil {
			if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, user.Id); err != nil {
				return "", nil, err
			}
		}
		return user.Username, detail, nil
	})
	return UpdateUser200JSONResponse(user), err
}

func (s *Server) ListAuditEvents(ctx context.Context, r ListAuditEventsRequestObject) (ListAuditEventsResponseObject, error) {
	limit, offset := page(r.Params.Limit, r.Params.Offset)
	rows, err := s.Store.Query(ctx, `SELECT id, at, actor, action, target, detail FROM audit_events ORDER BY id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (e AuditEvent, err error) {
		return e, row.Scan(&e.Id, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail)
	})
	if err != nil {
		return nil, err
	}
	out := AuditPage{Items: list(events)}
	err = s.Store.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&out.Total)
	return ListAuditEvents200JSONResponse(out), err
}

// CreateFirstAdmin adds an admin if there are no users yet.
func CreateFirstAdmin(ctx context.Context, st *store.Store, password string) (created bool, err error) {
	hash := auth.HashPassword(password)
	err = pgx.BeginFunc(ctx, st, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE users IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO users (username, display_name, role, password_hash)
			SELECT 'admin', 'Administrator', 'admin', $1 WHERE NOT EXISTS (SELECT 1 FROM users)`, hash)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		created = true
		return store.Audit(ctx, tx, "system", "user.created", "admin", map[string]any{"role": "admin"})
	})
	return created, err
}
