// Command clm runs the ClusterFuck CLM server.
package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/auth"
	"github.com/pheerlessliter/clusterfuck-clm/internal/caprogram"
	"github.com/pheerlessliter/clusterfuck-clm/internal/dnshost"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/acme"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/akamai"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/aws"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/cloudflare"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/ctlogs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/digicert"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/google"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/hydrantid"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/markmonitor"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/netlify"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/ns1"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/paloalto"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/tencent"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/webhook"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/secrets"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/worker"
	"github.com/pheerlessliter/clusterfuck-clm/web"
)

var version = "dev"

func main() {
	// Used by the container health check, whose image has no shell or curl.
	if len(os.Args) == 2 && os.Args[1] == "health" {
		client := http.Client{Timeout: 3 * time.Second}
		res, err := client.Get("http://127.0.0.1:" + port() + "/healthz")
		if err != nil || res.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func port() string { return env("PORT", "8080") }

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	interval, err := time.ParseDuration(env("CLM_CHECK_INTERVAL", "6h"))
	if err != nil || interval < time.Minute {
		return errors.New("CLM_CHECK_INTERVAL must be a duration of at least 1m, such as 6h")
	}
	scanner := &scan.Scanner{Timeout: 15 * time.Second, AllowLocal: os.Getenv("CLM_SCAN_ALLOW_LOCAL") == "true"}
	if file := os.Getenv("CLM_EXTRA_CA_FILE"); file != "" {
		if scanner.Roots, err = x509.SystemCertPool(); err != nil {
			return err
		}
		pem, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("CLM_EXTRA_CA_FILE: %w", err)
		}
		if !scanner.Roots.AppendCertsFromPEM(pem) {
			return errors.New("CLM_EXTRA_CA_FILE has no usable certificates")
		}
	}

	syncEvery, err := time.ParseDuration(env("CLM_SYNC_INTERVAL", "1h"))
	if err != nil || syncEvery < time.Minute {
		return errors.New("CLM_SYNC_INTERVAL must be a duration of at least 1m, such as 1h")
	}
	var box *secrets.Box
	if file := os.Getenv("CLM_MASTER_KEY_FILE"); file != "" {
		if box, err = secrets.Load(file); err != nil {
			return err
		}
	}
	kinds := allKinds(scanner)

	resolver, dnsServers := net.DefaultResolver, dnshost.SystemServers()
	if server := os.Getenv("CLM_DNS_SERVER"); server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			return errors.New("CLM_DNS_SERVER must be an address and port, such as 192.0.2.53:53")
		}
		dnsServers = []string{server}
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, server)
		}}
	}

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is not set")
	}
	st, err := store.Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := firstAdmin(ctx, st); err != nil {
		return err
	}

	sso, err := singleSignOn()
	if err != nil {
		return err
	}
	caReports := env("CLM_CA_REPORTS", caprogram.DefaultURL)
	if caReports == "off" {
		caReports = ""
	}
	apiHandler, err := (&api.Server{
		CAReports: caReports,
		SSO:       sso, ScanLocal: scanner.AllowLocal,
		Store: st, Version: version, Kinds: kinds, Secrets: box, Sync: syncEvery,
		SecureCookies: strings.HasPrefix(os.Getenv("CLM_PUBLIC_URL"), "https://"),
	}).Handler()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", apiHandler)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := st.Ping(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		}
	})
	mux.Handle("/", site())
	server := &http.Server{
		Addr: ":" + port(), Handler: securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
	}

	var background sync.WaitGroup
	background.Go(func() {
		(&worker.Worker{
			Store: st, Scanner: scanner, Kinds: kinds, Secrets: box, Resolver: dnshost.Network{Resolver: resolver, Servers: dnsServers, Control: scanner.Control}, PublicURL: os.Getenv("CLM_PUBLIC_URL"),
			Interval: interval, Sync: syncEvery, CAReports: caReports, Parallel: 8, Poll: 2 * time.Second,
		}).Run(ctx)
	})
	background.Go(func() {
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(drain)
	})
	slog.Info("listening", "address", server.Addr, "version", version)
	err = server.ListenAndServe()
	stop()
	background.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// allKinds are the systems that can be connected, in the order that people see.
func allKinds(scanner *scan.Scanner) []integrations.Kind {
	return append([]integrations.Kind{
		hydrantid.Kind, digicert.Kind, acme.Kind(scanner.Control, scanner.Roots),
		aws.DNSKind, cloudflare.DNSKind, ns1.Kind, markmonitor.Kind,
		akamai.Kind, cloudflare.Kind, netlify.Kind, paloalto.Kind(scanner.Control, scanner.Roots),
		aws.Kind, google.Kind, tencent.Kind,
		ctlogs.Kind,
	}, webhook.Kinds(scanner.Control, scanner.AllowLocal)...)
}

// singleSignOn returns nil if it is not set up.
func singleSignOn() (*auth.SSO, error) {
	issuer, public := os.Getenv("CLM_OIDC_ISSUER"), strings.TrimSuffix(os.Getenv("CLM_PUBLIC_URL"), "/")
	if issuer == "" {
		return nil, nil
	}
	id, file := os.Getenv("CLM_OIDC_CLIENT_ID"), os.Getenv("CLM_OIDC_CLIENT_SECRET_FILE")
	if id == "" || file == "" || public == "" {
		return nil, errors.New("CLM_OIDC_ISSUER also needs CLM_OIDC_CLIENT_ID, CLM_OIDC_CLIENT_SECRET_FILE and CLM_PUBLIC_URL")
	}
	secret, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("CLM_OIDC_CLIENT_SECRET_FILE: %w", err)
	}
	return &auth.SSO{
		Name: env("CLM_OIDC_NAME", "single sign-on"), Issuer: issuer, ClientID: id, ClientSecret: strings.TrimSpace(string(secret)),
		RedirectURL: public + api.SSOCallback, GroupsClaim: env("CLM_OIDC_GROUPS_CLAIM", "groups"),
		Scopes: strings.Fields(env("CLM_OIDC_SCOPES", "openid profile email groups")),
	}, nil
}

func firstAdmin(ctx context.Context, st *store.Store) error {
	password := os.Getenv("CLM_ADMIN_PASSWORD")
	generated := password == ""
	if generated {
		password = rand.Text()
	} else if len(password) < 12 {
		return errors.New("CLM_ADMIN_PASSWORD must have at least 12 characters")
	}
	created, err := api.CreateFirstAdmin(ctx, st, password)
	if created && generated {
		fmt.Fprintf(os.Stderr, "\n  First start. Sign in as \"admin\" with this password, then change it:\n\n      %s\n\n", password)
	}
	return err
}

// site serves the web UI. Paths that are not files belong to the UI's own router.
func site() http.Handler {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		panic(err)
	}
	files := http.FileServerFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if info, err := fs.Stat(dist, name); err != nil || info.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				http.NotFound(w, r)
				return
			}
			if _, err := fs.Stat(dist, "index.html"); err != nil {
				http.Error(w, "The web UI has not been built. Run: make web", http.StatusNotFound)
				return
			}
			r.URL.Path = "/"
		}
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}
