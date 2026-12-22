// Command scanner looks for certificates inside a network, for a ClusterFuck
// CLM server elsewhere.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scanner"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	server, err := url.Parse(os.Getenv("CLM_URL"))
	if err != nil || server.Host == "" || server.Scheme != "https" && server.Scheme != "http" {
		return errors.New("CLM_URL must be the address of ClusterFuck CLM, such as https://clm.example.com")
	}
	if server.Scheme == "http" {
		slog.Warn("CLM_URL does not use HTTPS, so others on the network can read the token")
	}
	token := os.Getenv("CLM_SCANNER_TOKEN")
	if file := os.Getenv("CLM_SCANNER_TOKEN_FILE"); file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("CLM_SCANNER_TOKEN_FILE: %w", err)
		}
		token = string(data)
	}
	if token = strings.TrimSpace(token); token == "" {
		return errors.New("set CLM_SCANNER_TOKEN to the token that was shown when you added the scanner")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if file := os.Getenv("CLM_EXTRA_CA_FILE"); file != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("CLM_EXTRA_CA_FILE: %w", err)
		}
		if !roots.AppendCertsFromPEM(data) {
			return errors.New("CLM_EXTRA_CA_FILE has no usable certificates")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	slog.Info("started", "server", server.Host, "version", version)
	(&scanner.Scanner{
		URL: server.String(), Token: token, Version: version,
		// A redirect would drop what is sent, so it counts as a wrong address.
		HTTP:    &http.Client{Transport: transport, Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Probe:   &scan.Scanner{Timeout: 5 * time.Second, AllowLocal: os.Getenv("CLM_SCAN_ALLOW_LOCAL") == "true"},
		Connect: 2 * time.Second, Report: 15 * time.Second, Poll: 10 * time.Second,
	}).Run(ctx)
	return nil
}
