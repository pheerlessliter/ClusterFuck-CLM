// Package api serves the public API described by api/openapi.yaml.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	middleware "github.com/oapi-codegen/nethttp-middleware"

	apispec "github.com/pheerlessliter/clusterfuck-clm/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/auth"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/secrets"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	basePath      = "/api/v1"
	sessionCookie = "clm_session"
	tokenPrefix   = "clm_"
	sessionLife   = 12 * time.Hour
	maxBody       = 6 << 20
)

type Server struct {
	Store   *store.Store
	Version string
	Kinds   []integrations.Kind
	Secrets *secrets.Box
	Sync    time.Duration // the default between syncs, as in worker.Worker
	// SecureCookies must be on whenever the site is served over HTTPS.
	SecureCookies bool
	SSO           *auth.SSO // nil without single sign-on
	// ScanLocal lets scanners look at loopback and link-local addresses.
	ScanLocal bool
	// CAReports is the bug tracker that reports about CAs come from. Empty means none.
	CAReports string

	signIns auth.Throttle
}

var _ StrictServerInterface = (*Server)(nil)

// Handler builds the API. It fails if any operation does not say who may use it.
func (s *Server) Handler() (http.Handler, error) {
	s.signIns.Max, s.signIns.Window = 10, 5*time.Minute

	spec, err := openapi3.NewLoader().LoadFromData(apispec.YAML)
	if err != nil {
		return nil, err
	}
	roles, err := minimumRoles(spec)
	if err != nil {
		return nil, err
	}

	strict := NewStrictHandlerWithOptions(s, []StrictMiddlewareFunc{requireRole(roles)}, StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, problem(http.StatusBadRequest, "invalid_request", "%v", err))
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) { writeError(w, err) },
	})
	validate := middleware.OapiRequestValidatorWithOptions(spec, &middleware.Options{
		SilenceServersWarning: true,
		Options: openapi3filter.Options{
			// Runs before the body is read, so strangers cannot make the
			// server parse large requests.
			AuthenticationFunc: func(ctx context.Context, in *openapi3filter.AuthenticationInput) error {
				if in.SecuritySchemeName == forScanners {
					if scannerFrom(ctx) == nil {
						return errSignedOut
					}
					return nil
				}
				if identityFrom(ctx) == nil {
					return errSignedOut
				}
				return nil
			},
		},
		ErrorHandlerWithOpts: func(_ context.Context, err error, w http.ResponseWriter, _ *http.Request, o middleware.ErrorHandlerOpts) {
			var body *openapi3filter.RequestError
			var security *openapi3filter.SecurityRequirementsError
			switch {
			case errors.As(err, &security):
				writeError(w, errSignedOut)
			case errors.As(err, &body):
				writeError(w, problem(http.StatusBadRequest, "invalid_request", "%s", explain(body)))
			case o.StatusCode == http.StatusNotFound:
				writeError(w, errNotFound)
			case o.StatusCode == http.StatusMethodNotAllowed:
				writeError(w, problem(o.StatusCode, "method_not_allowed", "That method is not supported here"))
			default:
				writeError(w, problem(http.StatusBadRequest, "invalid_request", "The request is not valid"))
			}
		},
	})

	mux := http.NewServeMux()
	HandlerWithOptions(strict, StdHTTPServerOptions{
		BaseURL:    basePath,
		BaseRouter: mux,
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, problem(http.StatusBadRequest, "invalid_request", "%v", err))
		},
	})
	handler := http.NewCrossOriginProtection().Handler(s.identify(validate(mux)))

	outer := http.NewServeMux()
	outer.HandleFunc("GET "+basePath+"/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(apispec.YAML)
	})
	if s.SSO != nil {
		for path, page := range map[string]http.HandlerFunc{ssoPath: s.startSSO, SSOCallback: s.finishSSO} {
			outer.Handle("GET "+path, s.identify(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "no-store")
				page(w, r)
			})))
		}
	}
	outer.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		w.Header().Set("Cache-Control", "no-store")
		handler.ServeHTTP(w, r)
	}))
	return outer, nil
}

func explain(e *openapi3filter.RequestError) string {
	var schema *openapi3.SchemaError
	where := "The request"
	if e.Parameter != nil {
		where = e.Parameter.Name
	}
	if errors.As(e.Err, &schema) {
		if path := strings.Join(schema.JSONPointer(), "."); path != "" {
			where = path
		}
		return where + ": " + schema.Reason
	}
	if e.Reason != "" {
		return where + ": " + e.Reason
	}
	return where + " is not valid"
}

// Roles, lowest first. A public operation has no entry here.
var roleOrder = []Role{Viewer, Member, Operator, Admin}

func (r Role) atLeast(other Role) bool {
	return slices.Index(roleOrder, r) >= slices.Index(roleOrder, other)
}

func minimumRoles(spec *openapi3.T) (map[string]string, error) {
	roles := map[string]string{}
	for path, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			role, _ := op.Extensions["x-min-role"].(string)
			open := op.Security != nil && len(*op.Security) == 0
			if role == forScanners && op.Security != nil && len(*op.Security) == 1 && (*op.Security)[0][forScanners] != nil {
				roles[strings.ToUpper(op.OperationID[:1])+op.OperationID[1:]] = role
				continue
			}
			if role != "public" && !Role(role).Valid() || open != (role == "public") {
				return nil, fmt.Errorf("%s %s: x-min-role %q is missing, unknown or does not match its security", method, path, role)
			}
			// The generator capitalises operation ids.
			roles[strings.ToUpper(op.OperationID[:1])+op.OperationID[1:]] = role
		}
	}
	return roles, nil
}

func requireRole(roles map[string]string) StrictMiddlewareFunc {
	return func(next StrictHandlerFunc, operation string) StrictHandlerFunc {
		return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
			role, ok := roles[operation]
			if !ok {
				return nil, fmt.Errorf("operation %s has no minimum role", operation)
			}
			if role == forScanners {
				if scannerFrom(ctx) == nil {
					return nil, errSignedOut
				}
			} else if role != "public" {
				id := identityFrom(ctx)
				if id == nil {
					return nil, errSignedOut
				}
				if !id.Role.atLeast(Role(role)) {
					return nil, problem(http.StatusForbidden, "forbidden", "This needs the %s role or higher", role)
				}
			}
			return next(ctx, w, r, request)
		}
	}
}

// identity is who is making a request.
type identity struct {
	UserID      uuid.UUID
	Username    string
	DisplayName string
	Role        Role // for a token, never higher than the token's own role
	Teams       []uuid.UUID
	SessionHash []byte
	TokenName   string
}

func (i *identity) actor() string {
	if i.TokenName != "" {
		return i.Username + " (token: " + i.TokenName + ")"
	}
	return i.Username
}

type contextKey int

const (
	identityKey contextKey = iota
	clientKey
	scannerKey
)

func identityFrom(ctx context.Context) *identity {
	id, _ := ctx.Value(identityKey).(*identity)
	return id
}

func (s *Server) identify(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, _, _ := strings.Cut(r.RemoteAddr, "%")
		if i := strings.LastIndex(client, ":"); i > 0 {
			client = client[:i]
		}
		ctx := context.WithValue(r.Context(), clientKey, client)

		var id *identity
		var err error
		if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(bearer, scannerPrefix) {
			var scanner *uuid.UUID
			scanner, err = s.fromScannerToken(ctx, bearer)
			ctx = context.WithValue(ctx, scannerKey, scanner)
		} else if ok {
			id, err = s.fromToken(ctx, bearer)
		} else if cookie, cerr := r.Cookie(sessionCookie); cerr == nil {
			id, err = s.fromSession(ctx, cookie.Value)
		}
		if err != nil {
			writeError(w, err)
			return
		}
		if id != nil {
			ctx = context.WithValue(ctx, identityKey, id)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

const identityColumns = `u.id, u.username, u.display_name, a.role, a.teams`

func (s *Server) fromSession(ctx context.Context, secret string) (*identity, error) {
	id := &identity{SessionHash: auth.HashSecret(secret)}
	err := s.Store.QueryRow(ctx, `SELECT `+identityColumns+`
		FROM sessions x JOIN users u ON u.id = x.user_id JOIN user_access a ON a.user_id = u.id
		WHERE x.token_hash = $1 AND x.expires_at > now() AND NOT u.disabled`, id.SessionHash).
		Scan(&id.UserID, &id.Username, &id.DisplayName, &id.Role, &id.Teams)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return id, err
}

func (s *Server) fromToken(ctx context.Context, secret string) (*identity, error) {
	id := &identity{}
	var limit Role
	err := s.Store.QueryRow(ctx, `
		WITH x AS (
			UPDATE api_tokens SET last_used_at = now()
			WHERE token_hash = $1 AND expires_at > now()
			RETURNING user_id, name, role
		)
		SELECT `+identityColumns+`, x.name, x.role FROM x JOIN users u ON u.id = x.user_id JOIN user_access a ON a.user_id = u.id
		-- Someone who has left can no longer sign in, but nobody tells this server.
		WHERE NOT u.disabled AND (u.sso_subject IS NULL OR u.sso_signed_in_at > now() - interval '30 days')`, auth.HashSecret(secret)).
		Scan(&id.UserID, &id.Username, &id.DisplayName, &id.Role, &id.Teams, &id.TokenName, &limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if id.Role.atLeast(limit) {
		id.Role = limit
	}
	return id, err
}

// apiError is an error whose message is meant for the caller.
type apiError struct {
	status int
	body   Error
}

func (e *apiError) Error() string { return e.body.Message }

func problem(status int, code, format string, args ...any) *apiError {
	return &apiError{status, Error{Code: code, Message: fmt.Sprintf(format, args...)}}
}

var (
	errSignedOut = problem(http.StatusUnauthorized, "signed_out", "Sign in first")
	errNotFound  = problem(http.StatusNotFound, "not_found", "That does not exist")
	errTokenUse  = problem(http.StatusForbidden, "session_required", "API tokens cannot do this; sign in instead")
)

func writeError(w http.ResponseWriter, err error) {
	var known *apiError
	var tooLarge *http.MaxBytesError
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &known):
	case errors.As(err, &tooLarge):
		known = problem(http.StatusRequestEntityTooLarge, "too_large", "The request is too large")
	case errors.Is(err, pgx.ErrNoRows):
		known = errNotFound
	case errors.As(err, &pg) && pg.Code == "22021": // text PostgreSQL cannot store, such as a NUL
		known = problem(http.StatusBadRequest, "invalid_request", "The request contains characters that are not allowed")
	default:
		slog.Error("request failed", "error", err)
		known = problem(http.StatusInternalServerError, "internal", "Something went wrong on the server")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(known.status)
	json.NewEncoder(w).Encode(known.body)
}

func violates(err error, constraint string) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.ConstraintName == constraint
}

// change runs f and records its audit event in one transaction.
func (s *Server) change(ctx context.Context, action string, f func(tx pgx.Tx) (target string, detail map[string]any, err error)) error {
	return pgx.BeginFunc(ctx, s.Store, func(tx pgx.Tx) error {
		target, detail, err := f(tx)
		if err != nil {
			return err
		}
		return store.Audit(ctx, tx, identityFrom(ctx).actor(), action, target, detail)
	})
}

func page(limit *Limit, offset *Offset) (int, int) {
	l, o := 50, 0
	if limit != nil {
		l = *limit
	}
	if offset != nil {
		o = *offset
	}
	return l, o
}

// contains builds a LIKE pattern that matches the text literally.
func contains(q string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.TrimSpace(q)) + "%"
}
