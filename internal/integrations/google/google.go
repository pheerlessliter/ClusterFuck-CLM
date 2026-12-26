// Package google reads the two places where Google Cloud keeps certificates for
// its load balancers: Certificate Manager, and the older SSL certificates of
// Compute Engine. It only reads.
// API references: https://docs.cloud.google.com/certificate-manager/docs/reference/certificate-manager/rest
// and https://docs.cloud.google.com/compute/docs/reference/rest/v1/sslCertificates
package google

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	googleauth "golang.org/x/oauth2/google"
	"golang.org/x/oauth2/jwt"
	"golang.org/x/sync/errgroup"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

const (
	managerVersion   = "v1"
	computeVersion   = "v1"
	resourcesVersion = "v3"
)

var Kind = integrations.Kind{
	ID:          "google",
	Name:        "Google Cloud",
	Category:    integrations.CategoryCloud,
	APIs:        []integrations.API{{Name: "Certificate Manager", Version: managerVersion}, {Name: "Compute Engine", Version: computeVersion}, {Name: "Resource Manager", Version: resourcesVersion}},
	Description: "Reads the certificates in Certificate Manager and the SSL certificates of Compute Engine, which load balancers use them, and renewals that are stuck. Covers one project or a whole organization. It changes nothing in Google Cloud.",
	Permissions: []integrations.Permission{
		{Name: "certificatemanager.certs.list, certificatemanager.certmaps.list", Why: "Reads the certificates in Certificate Manager and what uses them. The role Certificate Manager Viewer has both."},
		{Name: "compute.sslCertificates.list", Why: "Reads the SSL certificates of Compute Engine. The role Compute Network Viewer has this and the next ones."},
		{Name: "compute.targetHttpsProxies.list, compute.targetSslProxies.list, compute.forwardingRules.list, compute.globalForwardingRules.list", Why: "Shows which load balancers use each certificate, and at which addresses."},
		{Name: "resourcemanager.projects.get", Why: "Finds the projects and their names. Both roles have it."},
	},
	Fields: []integrations.Field{
		{Name: "projects", Label: "Project IDs", Optional: true, Help: "Separated by commas, such as shop-prod, shop-test. Leave blank for every project that the service account can see, which is the whole organization if it has its roles there."},
		{Name: "key", Label: "Service account key", Optional: true, Secret: true, Help: "The whole content of the JSON file. Leave blank to use the identity that this server runs with, which is safer. In the project of the service account, turn on the Cloud Resource Manager and Certificate Manager APIs."},
	},
	Connect: func(s map[string]string) (any, error) { return New(s) },
}

const parallel = 8

type Client struct {
	projects []string
	key      *key // nil to use the identity of the server
	now      func() time.Time

	tokenURL, resourcesURL, managerURL, computeURL string
	// every is the time between requests to Certificate Manager. All of them
	// count for the project of the service account, which gets 300 a minute.
	every time.Duration
}

var _ integrations.DeploymentLister = (*Client)(nil)

type key struct {
	Type         string `json:"type"`
	Email        string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
}

var projectPattern = regexp.MustCompile(`^([a-z0-9.-]+:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

func New(s map[string]string) (*Client, error) {
	c := &Client{
		now: time.Now, every: 250 * time.Millisecond,
		tokenURL:     googleauth.Endpoint.TokenURL,
		resourcesURL: "https://cloudresourcemanager.googleapis.com/" + resourcesVersion,
		managerURL:   "https://certificatemanager.googleapis.com/" + managerVersion,
		computeURL:   "https://compute.googleapis.com/compute/" + computeVersion,
	}
	c.projects = strings.FieldsFunc(s["projects"], func(r rune) bool { return strings.ContainsRune(", \n\t", r) })
	slices.Sort(c.projects)
	c.projects = slices.Compact(c.projects)
	for _, p := range c.projects {
		if !projectPattern.MatchString(p) {
			return nil, fmt.Errorf("%q is not a project ID, such as shop-prod. The name and the number of a project do not work", p)
		}
	}
	if s["key"] != "" {
		// Only the parts that are needed are taken from the file. It can also
		// say where to send the credentials, which is not up to the file.
		if err := json.Unmarshal([]byte(s["key"]), &c.key); err != nil || c.key == nil {
			return nil, errors.New("the service account key is not JSON. Paste the whole content of the file")
		}
		if c.key.Type != "service_account" || c.key.Email == "" || c.key.PrivateKey == "" {
			return nil, errors.New("this is not the key of a service account. For workload identity federation, leave it blank and set GOOGLE_APPLICATION_CREDENTIALS on the server")
		}
	}
	return c, nil
}

// session is a Client that is signed in.
type session struct {
	resources, manager, compute *rest.Client
	now                         time.Time
}

func (c *Client) signIn(ctx context.Context) (*session, error) {
	// Certificate Manager has no scope for reading only.
	const scope = "https://www.googleapis.com/auth/cloud-platform"
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 30 * time.Second})
	var tokens oauth2.TokenSource
	if c.key != nil {
		config := jwt.Config{Email: c.key.Email, PrivateKey: []byte(c.key.PrivateKey), PrivateKeyID: c.key.PrivateKeyID, Scopes: []string{scope}, TokenURL: c.tokenURL}
		tokens = config.TokenSource(ctx)
	} else {
		found, err := googleauth.FindDefaultCredentials(ctx, scope)
		if err != nil {
			return nil, errors.New("no Google Cloud credentials: enter a service account key, or run this server with an identity of its own")
		}
		tokens = found.TokenSource
	}
	if _, err := tokens.Token(); err != nil {
		var refused *oauth2.RetrieveError
		if errors.As(err, &refused) && refused.Response != nil && refused.Response.StatusCode/100 == 4 {
			return nil, errors.New("Google rejected the credentials. The key may be deleted or turned off, or this server's clock may be wrong")
		}
		return nil, fmt.Errorf("signing in to Google Cloud: %w", err)
	}
	client := func(system, base string, every time.Duration) *rest.Client {
		return &rest.Client{
			System: system, Base: base, Every: every, Busy: 20 * time.Second, Explain: explain,
			Sign: func(r *http.Request, _ []byte) {
				if t, err := tokens.Token(); err == nil { // otherwise the answer is a 401
					t.SetAuthHeader(r)
				}
			},
		}
	}
	return &session{
		resources: client("Google Cloud", c.resourcesURL, 0), manager: client("Certificate Manager", c.managerURL, c.every),
		compute: client("Compute Engine", c.computeURL, 0), now: c.now(),
	}, nil
}

// apiError is what Google itself says about a refused request.
type apiError struct {
	message  string
	off      bool   // the API is turned off, or the project has no billing account
	consumer string // the project that this is about, as projects/ and its number or ID
}

func (e *apiError) Error() string { return "Google Cloud answered: " + e.message }

func explain(status int, body []byte) error {
	var answer struct {
		Error struct {
			Message string `json:"message"`
			Details []struct {
				Reason   string            `json:"reason"`
				Metadata map[string]string `json:"metadata"`
			} `json:"details"`
		} `json:"error"`
	}
	if status == http.StatusUnauthorized || json.Unmarshal(body, &answer) != nil || answer.Error.Message == "" {
		return nil
	}
	e := &apiError{message: strings.Join(strings.Fields(answer.Error.Message), " ")}
	if len(e.message) > 500 {
		e.message = strings.ToValidUTF8(e.message[:500], "") + "…"
	}
	for _, d := range answer.Error.Details {
		if d.Reason == "SERVICE_DISABLED" || d.Reason == "BILLING_DISABLED" {
			e.off, e.consumer = true, d.Metadata["consumer"]
		}
	}
	return e
}

// pages reads a list to its end. Every kind of answer has its next page token
// in the same field.
func pages[T any](ctx context.Context, c *rest.Client, path string, query url.Values, each func(T)) error {
	if query == nil {
		query = url.Values{}
	}
	for {
		var raw json.RawMessage
		if err := c.Call(ctx, http.MethodGet, path+"?"+query.Encode(), "application/json", nil, &raw); err != nil {
			return err
		}
		var page T
		var next struct {
			Token string `json:"nextPageToken"`
		}
		if err := errors.Join(json.Unmarshal(raw, &page), json.Unmarshal(raw, &next)); err != nil {
			return fmt.Errorf("the answer from %s could not be read: %w", c.System, err)
		}
		each(page)
		if next.Token == "" {
			return nil
		}
		query.Set("pageToken", next.Token)
	}
}

type project struct {
	Name        string `json:"name"` // projects/ and its number
	ID          string `json:"projectId"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
}

func (p project) String() string {
	if p.DisplayName == "" || p.DisplayName == p.ID {
		return p.ID
	}
	return p.DisplayName + " (" + p.ID + ")"
}

// without is true if err only means that this project does not use an API, so
// it has nothing there. The project of the service account can be the one that
// lacks it, and then nothing is known about this one.
func (p project) without(err error) bool {
	var e *apiError
	return errors.As(err, &e) && e.off && (e.consumer == p.Name || e.consumer == "projects/"+p.ID)
}

// Google Workspace makes one of these for every script that someone writes.
var scriptProject = regexp.MustCompile(`^sys-\d+$`)

func (s *session) everyProject(ctx context.Context) ([]project, error) {
	var out []project
	err := pages(ctx, s.resources, "/projects:search", url.Values{"query": {"state:ACTIVE"}}, func(page struct {
		Projects []project `json:"projects"`
	}) {
		for _, p := range page.Projects {
			if p.State == "ACTIVE" && !scriptProject.MatchString(p.ID) {
				out = append(out, p)
			}
		}
	})
	if err == nil && len(out) == 0 {
		err = errors.New("the credentials cannot see any project. Give the service account its roles on a project, a folder or the organization")
	}
	return out, err
}

const (
	managerHost = "//certificatemanager.googleapis.com/"
	computeHost = "//compute.googleapis.com/"
)

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (skipped int, err error) {
	s, err := c.signIn(ctx)
	if err != nil {
		return 0, err
	}
	var projects []project
	for _, id := range c.projects {
		projects = append(projects, project{ID: id})
	}
	if len(projects) == 0 {
		if projects, err = s.everyProject(ctx); err != nil {
			return 0, err
		}
	}

	// Projects are read side by side, but saved one at a time.
	var mu sync.Mutex
	unread := map[string]bool{} // beginnings of external IDs
	why := make([]error, len(projects))
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(parallel)
	for i, p := range projects {
		group.Go(func() error {
			if p.Name == "" {
				if err := s.resources.Call(ctx, http.MethodGet, "/projects/"+url.PathEscape(p.ID), "application/json", nil, &p); err != nil {
					p.ID, p.Name = c.projects[i], ""
					mu.Lock()
					defer mu.Unlock()
					why[i] = err
					unread[managerHost+"projects/"+p.ID+"/"], unread[computeHost+"projects/"+p.ID+"/"] = true, true
					return ctx.Err()
				}
			}
			found := s.read(ctx, p)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			mu.Lock()
			defer mu.Unlock()
			projects[i] = p
			why[i] = cmp.Or(found.why...)
			for _, prefix := range found.unread {
				unread[prefix] = true
			}
			skipped += found.skipped
			for _, d := range found.deployments {
				if err := save(d); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return skipped, err
	}
	if len(unread) == 0 {
		return skipped, nil
	}
	reason := summary(projects, why)
	if !slices.ContainsFunc(projects, func(p project) bool {
		return !unread[managerHost+"projects/"+p.ID+"/"] || !unread[computeHost+"projects/"+p.ID+"/"]
	}) {
		return skipped, errors.New(reason)
	}
	return skipped, &integrations.Incomplete{Reason: reason, Unread: func(externalID string) bool {
		for prefix := range unread {
			if strings.HasPrefix(externalID, prefix) {
				return true
			}
		}
		return false
	}}
}

// summary says which projects could not be read and why, with a few examples.
func summary(projects []project, why []error) string {
	failed := 0
	var examples []string
	for i, err := range why {
		if err == nil {
			continue
		}
		if failed++; failed <= 3 {
			examples = append(examples, projects[i].String()+": "+strings.TrimSuffix(err.Error(), "."))
		}
	}
	if len(projects) == 1 {
		return examples[0] + "."
	}
	out := fmt.Sprintf("%d of %d projects could not be read completely. %s.", failed, len(projects), strings.Join(examples, ". "))
	if failed > len(examples) {
		out += fmt.Sprintf(" And %d more.", failed-len(examples))
	}
	return out
}
