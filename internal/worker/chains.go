package worker

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	chainsAtOnce    = 500
	downloadsAtOnce = 20
	maxCAFile       = 256 << 10
)

// completeChains finds the CA of each certificate, and what is above it.
func (w *Worker) completeChains(ctx context.Context) error {
	for _, step := range []func(context.Context) error{w.rereadCertificates, w.linkCAs, w.downloadCAs, w.judgeCAs, w.linkCAs} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}

func parseOne(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// rereadCertificates fills in what an earlier version did not save.
func (w *Worker) rereadCertificates(ctx context.Context) error {
	for {
		rows, err := w.Store.Query(ctx, `SELECT id, pem FROM certificates WHERE issuer_hash IS NULL AND pem <> '' LIMIT $1`, chainsAtOnce)
		if err != nil {
			return err
		}
		type saved struct {
			ID  uuid.UUID
			PEM string
		}
		batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[saved])
		if err != nil || len(batch) == 0 {
			return err
		}
		for _, s := range batch {
			x, err := parseOne(s.PEM)
			if err != nil {
				return fmt.Errorf("certificate %s: %w", s.ID, err)
			}
			c := certs.FromX509(x)
			if err := store.SaveCAs(ctx, w.Store, []*x509.Certificate{x}); err != nil {
				return err
			}
			if _, err := w.Store.Exec(ctx, `UPDATE certificates SET issuer_hash = $2, authority_key = $3, ca_url = $4, self_signed = $5 WHERE id = $1`,
				s.ID, c.IssuerHash, c.AuthorityKey, c.CAURL, c.SelfSigned); err != nil {
				return err
			}
		}
	}
}

// linkCAs ties certificates to the CA that signed them. If the certificate
// itself is not here, its signature cannot be checked. Then only a public CA
// will do, because nobody else can have one with the same name.
func (w *Worker) linkCAs(ctx context.Context) error {
	rows, err := w.Store.Query(ctx, `
		SELECT c.id, c.pem, a.sha256, a.pem FROM certificates c JOIN ca_certificates a ON a.subject_hash = c.issuer_hash
			AND (a.subject_key = c.authority_key OR a.subject_key = '' OR c.authority_key = '')
		WHERE c.ca_sha256 IS NULL AND NOT c.self_signed AND (c.pem <> '' OR a.trust = 'public')
		UNION ALL
		SELECT c.id, '', a.sha256, '' FROM certificates c JOIN ca_certificates a ON a.name = c.issuer AND a.trust = 'public'
		WHERE c.ca_sha256 IS NULL AND c.issuer_hash IS NULL AND c.pem = ''
		ORDER BY 1, 3`)
	if err != nil {
		return err
	}
	type pair struct {
		ID      uuid.UUID
		PEM     string
		SHA256  string
		Issuing string
	}
	pairs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pair])
	if err != nil {
		return err
	}
	cas, linked := map[string]*x509.Certificate{}, map[uuid.UUID]bool{}
	for _, p := range pairs {
		if linked[p.ID] {
			continue
		}
		if p.PEM != "" {
			ca := cas[p.SHA256]
			if ca == nil {
				if ca, err = parseOne(p.Issuing); err != nil {
					return err
				}
				cas[p.SHA256] = ca
			}
			c, err := parseOne(p.PEM)
			if err != nil {
				return err
			}
			if !certs.IsIssuer(c, ca) {
				continue
			}
		}
		linked[p.ID] = true
		if _, err := w.Store.Exec(ctx, `UPDATE certificates SET ca_sha256 = $2 WHERE id = $1`, p.ID, p.SHA256); err != nil {
			return err
		}
	}
	return nil
}

// downloadCAs gets missing CA certificates from the addresses in the
// certificates that they signed.
func (w *Worker) downloadCAs(ctx context.Context) error {
	rows, err := w.Store.Query(ctx, `
		SELECT DISTINCT ca_url FROM (
			SELECT ca_url FROM certificates WHERE ca_sha256 IS NULL AND NOT self_signed AND not_after > now()
			UNION ALL
			SELECT ca_url FROM ca_certificates WHERE trust = 'unknown' AND checked_at IS NOT NULL
		) x WHERE ca_url <> '' AND NOT EXISTS (SELECT 1 FROM ca_downloads d WHERE d.url = x.ca_url AND d.next_try_at > now())
		LIMIT $1`, downloadsAtOnce)
	if err != nil {
		return err
	}
	urls, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, url := range urls {
		found, err := w.download(ctx, url)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait := 7 * 24 * time.Hour
		if err != nil {
			slog.Warn("CA certificate not downloaded", "url", url, "error", err)
			wait = 24 * time.Hour
		}
		if err := store.SaveCAs(ctx, w.Store, found); err != nil {
			return err
		}
		if _, err := w.Store.Exec(ctx, `INSERT INTO ca_downloads (url, next_try_at) VALUES ($1, now() + $2::interval)
			ON CONFLICT (url) DO UPDATE SET next_try_at = EXCLUDED.next_try_at`, url, wait); err != nil {
			return err
		}
	}
	return nil
}

func (w *Worker) download(ctx context.Context, url string) ([]*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{Control: w.publicOnly}).DialContext}}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the answer was %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxCAFile))
	if err != nil {
		return nil, err
	}
	return certs.ParseCAs(data)
}

// publicOnly is for net.Dialer. Whoever makes a certificate chooses the address
// in it, so it must not lead into the network that this runs in. Public CAs have
// no need for that, and the others can be imported.
func (w *Worker) publicOnly(network, address string, c syscall.RawConn) error {
	if err := w.Scanner.Control(network, address, c); err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if ap.Addr().Unmap().IsPrivate() && !w.Scanner.AllowLocal {
		return errors.New("addresses in private networks are not allowed")
	}
	return nil
}

// judgeCAs works out for each CA whether browsers trust it, and whether that
// depends on a P-256 key. It starts over when one was added, and once a day,
// because CAs end.
func (w *Worker) judgeCAs(ctx context.Context) error {
	var due bool
	if err := w.Store.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ca_certificates WHERE checked_at IS NULL OR checked_at < now() - interval '1 day')`).Scan(&due); err != nil || !due {
		return err
	}
	rows, err := w.Store.Query(ctx, `SELECT sha256, pem FROM ca_certificates`)
	if err != nil {
		return err
	}
	all := map[string]*x509.Certificate{}
	var sha, text string
	if _, err := pgx.ForEachRow(rows, []any{&sha, &text}, func() (err error) {
		all[sha], err = parseOne(text)
		return err
	}); err != nil {
		return err
	}
	private, known := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range all {
		known.AddCert(c)
		if certs.IsIssuer(c, c) {
			private.AddCert(c)
		}
	}
	// The same CA can have several certificates, each with its own way up. A
	// browser needs only one that is good.
	type verdict struct{ trust, p256 string }
	verdicts := map[string]verdict{}
	var roots []*x509.Certificate
	key := func(c *x509.Certificate) string { return string(c.RawSubject) + string(c.RawSubjectPublicKeyInfo) }
	for _, c := range all {
		v, seen := verdicts[key(c)]
		if !seen {
			v.trust = "unknown"
		}
		for _, chain := range chains(c, w.PublicRoots, known) {
			// The roots are kept too, for what they signed themselves.
			roots = append(roots, chain[len(chain)-1])
			weak := ""
			for _, above := range chain {
				if certs.KeyType(above) == certs.P256 {
					weak = certs.DisplayName(above)
					break
				}
			}
			if v.trust != "public" || weak == "" {
				v = verdict{"public", weak}
			}
		}
		if v.trust == "unknown" && len(chains(c, private, known)) > 0 {
			v.trust = "private"
		}
		verdicts[key(c)] = v
	}
	for sha, c := range all {
		v := verdicts[key(c)]
		if _, err := w.Store.Exec(ctx, `UPDATE ca_certificates SET trust = $2, p256_ca = $3, checked_at = now() WHERE sha256 = $1`, sha, v.trust, v.p256); err != nil {
			return err
		}
	}
	return store.SaveCAs(ctx, w.Store, roots)
}

// chains returns the ways from a CA to a root. Without roots, those are the
// ones that the system trusts.
func chains(ca *x509.Certificate, roots, known *x509.CertPool) [][]*x509.Certificate {
	found, err := ca.Verify(x509.VerifyOptions{Roots: roots, Intermediates: known, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil
	}
	return found
}
