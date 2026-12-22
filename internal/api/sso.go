package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/pheerlessliter/clusterfuck-clm/internal/auth"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	ssoPath = basePath + "/session/sso"
	// SSOCallback is where the provider sends people back to.
	SSOCallback = ssoPath + "/callback"
	ssoCookie   = "clm_sso"
	ssoTime     = 10 * time.Minute
)

// startSSO and finishSSO are pages for a browser, not API operations: they
// answer with redirects, and an error has to end up on the sign-in page.
func (s *Server) startSSO(w http.ResponseWriter, r *http.Request) {
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	to, err := s.SSO.Start(r.Context(), state, nonce, verifier)
	if err != nil {
		slog.Error("single sign-on is not available", "error", err)
		ssoFailed(w, r, "unavailable")
		return
	}
	back := base64.RawURLEncoding.EncodeToString([]byte(localPath(r.URL.Query().Get("return"))))
	http.SetCookie(w, s.ssoCookie(strings.Join([]string{state, nonce, verifier, back}, "."), ssoTime))
	http.Redirect(w, r, to, http.StatusFound)
}

func (s *Server) finishSSO(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(ssoCookie)
	http.SetCookie(w, s.ssoCookie("", 0))
	q := r.URL.Query()
	var parts []string
	if err == nil {
		parts = strings.Split(cookie.Value, ".")
	}
	// The state proves that this browser started this sign-in.
	if len(parts) != 4 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(q.Get("state"))) != 1 {
		ssoFailed(w, r, "expired")
		return
	}
	if q.Get("error") != "" {
		slog.Warn("the identity provider refused a sign-in", "error", q.Get("error"), "description", q.Get("error_description"))
		ssoFailed(w, r, "refused")
		return
	}
	person, err := s.SSO.Finish(r.Context(), q.Get("code"), parts[1], parts[2])
	if err != nil {
		slog.Error("single sign-on failed", "error", err)
		ssoFailed(w, r, "failed")
		return
	}
	secret, err := s.signInPerson(r.Context(), person)
	if errors.Is(err, errDisabled) {
		ssoFailed(w, r, "disabled")
		return
	}
	if err != nil {
		slog.Error("single sign-on failed", "error", err)
		ssoFailed(w, r, "failed")
		return
	}
	w.Header().Add("Set-Cookie", *s.cookie(secret, sessionLife))
	back, _ := base64.RawURLEncoding.DecodeString(parts[3])
	http.Redirect(w, r, localPath(string(back)), http.StatusFound)
}

func ssoFailed(w http.ResponseWriter, r *http.Request, why string) {
	http.Redirect(w, r, "/?"+url.Values{"sso": {why}}.Encode(), http.StatusFound)
}

// localPath keeps a link from sending people to another site after sign-in.
func localPath(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.Contains(s, `\`) {
		return "/"
	}
	return s
}

// ssoCookie is Lax, because the browser comes back from another site.
func (s *Server) ssoCookie(value string, life time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name: ssoCookie, Value: value, Path: ssoPath, HttpOnly: true, Secure: s.SecureCookies,
		SameSite: http.SameSiteLaxMode, MaxAge: int(life.Seconds()),
	}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

var errDisabled = errors.New("the user is disabled")

// signInPerson adds or updates the user and starts a session.
func (s *Server) signInPerson(ctx context.Context, p auth.Person) (secret string, err error) {
	client, _ := ctx.Value(clientKey).(string)
	secret, hash := auth.NewSecret("")
	refused := false
	err = pgx.BeginFunc(ctx, s.Store, func(tx pgx.Tx) error {
		var id uuid.UUID
		var username string
		var disabled bool
		err := tx.QueryRow(ctx, `UPDATE users SET display_name = $2, sso_groups = $3, sso_signed_in_at = now()
			WHERE sso_subject = $1 RETURNING id, username, disabled`, p.Subject, p.Name, p.Groups).Scan(&id, &username, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			// A local account of the same name may belong to someone else, so
			// the two are never joined.
			err = tx.QueryRow(ctx, `INSERT INTO users (username, display_name, role, password_hash, sso_subject, sso_groups, sso_signed_in_at)
				SELECT CASE WHEN EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1)) THEN $1 || ' (SSO)' ELSE $1 END,
				       $2, 'viewer', '', $3, $4, now()
				RETURNING id, username`, p.Username, p.Name, p.Subject, p.Groups).Scan(&id, &username)
			if err == nil {
				err = store.Audit(ctx, tx, "single sign-on", "user.created", username, map[string]any{"groups": p.Groups})
			}
		}
		if err != nil {
			return err
		}
		if disabled {
			refused = true
			return store.Audit(ctx, tx, username, "session.failed", "sign-in", map[string]any{"client": client, "disabled": true})
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + $3::interval)`,
			hash, id, sessionLife); err != nil {
			return err
		}
		return store.Audit(ctx, tx, username, "session.started", "single sign-on", map[string]any{"client": client})
	})
	if err == nil && refused {
		err = errDisabled
	}
	return secret, err
}

func (s *Server) GetRoleGroups(ctx context.Context, _ GetRoleGroupsRequestObject) (GetRoleGroupsResponseObject, error) {
	out, err := roleGroups(ctx, s.Store)
	return GetRoleGroups200JSONResponse(out), err
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func roleGroups(ctx context.Context, q querier) (out RoleGroups, err error) {
	err = q.QueryRow(ctx, `
		SELECT ARRAY(SELECT group_name FROM role_groups WHERE role = 'admin' ORDER BY 1),
		       ARRAY(SELECT group_name FROM role_groups WHERE role = 'operator' ORDER BY 1),
		       ARRAY(SELECT group_name FROM role_groups WHERE role = 'member' ORDER BY 1),
		       ARRAY(SELECT DISTINCT unnest(sso_groups) FROM users ORDER BY 1 LIMIT 1000)`).
		Scan(&out.Admin, &out.Operator, &out.Member, &out.Seen)
	return out, err
}

func (s *Server) SetRoleGroups(ctx context.Context, r SetRoleGroupsRequestObject) (SetRoleGroupsResponseObject, error) {
	var out RoleGroups
	err := s.change(ctx, "role_groups.changed", func(tx pgx.Tx) (string, map[string]any, error) {
		if _, err := tx.Exec(ctx, `DELETE FROM role_groups`); err != nil {
			return "", nil, err
		}
		for role, groups := range map[Role][]string{Admin: r.Body.Admin, Operator: r.Body.Operator, Member: r.Body.Member} {
			if _, err := tx.Exec(ctx, `INSERT INTO role_groups (role, group_name)
				SELECT DISTINCT ON (lower(g)) $1, g FROM (SELECT trim(x) AS g FROM unnest($2::text[]) x) y WHERE g <> ''`, role, groups); err != nil {
				return "", nil, err
			}
		}
		var err error
		out, err = roleGroups(ctx, tx)
		return "roles", map[string]any{"admin": out.Admin, "operator": out.Operator, "member": out.Member}, err
	})
	return SetRoleGroups200JSONResponse(out), err
}
