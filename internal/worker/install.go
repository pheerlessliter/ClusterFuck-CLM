package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	// How long a platform may take to show the effect of a request to it.
	startWithin, uploadWithin, serveWithin = time.Hour, time.Hour, 6 * time.Hour

	// Platforms have quotas, and nothing there takes only seconds.
	minInstallWait = 20 * time.Second

	goesLiveAtOnce = "Change management is off for it in %s, so the new certificate goes live as soon as it is uploaded."
	noChain        = "The CA did not send the intermediate certificates along, so some visitors may not trust the new certificate."
)

// site is where a certificate gets installed.
type site struct {
	integrations.Installer
	ID       uuid.UUID
	Place    string // the platform's own id
	Platform string
}

func (w *Worker) site(ctx context.Context, r request) (s site, err error) {
	if r.Deployment == nil {
		return s, errors.New("The place to install it is gone")
	}
	var integration uuid.UUID
	if err := w.Store.QueryRow(ctx, `SELECT d.id, d.external_id, i.id, i.name FROM deployments d JOIN integrations i ON i.id = d.integration_id
		WHERE d.id = $1`, *r.Deployment).Scan(&s.ID, &s.Place, &integration, &s.Platform); err != nil {
		return s, err
	}
	s.Installer, err = connectAs[integrations.Installer](ctx, w.Store, w.Kinds, w.Secrets, integration, ErrNotInstalling)
	return s, err
}

// look finds out what goes on at the platform. If that is not known now, the
// request waits, because looking again is harmless.
func (w *Worker) look(ctx context.Context, j job, r request) (s site, i integrations.Installation, ok bool, err error) {
	s, err = w.site(ctx, r)
	if errors.Is(err, ErrNotInstalling) || r.Deployment == nil {
		if r.Deployment != nil {
			err = errors.New("Installing certificates is turned off for " + s.Platform)
		}
		return s, i, false, w.fail(ctx, j, r, err.Error())
	}
	if err == nil {
		i, err = s.Installation(ctx, s.Place)
	}
	if ctx.Err() != nil {
		return s, i, false, context.Cause(ctx)
	}
	if err != nil {
		slog.Warn("installation not looked up", "request", r.ID, "error", err)
		return s, i, false, w.step(ctx, j, r, r.phase(), "The last look failed: "+err.Error())
	}
	return s, i, true, nil
}

// phase is the status while the platform is busy.
func (r request) phase() string {
	if r.Certificate == nil {
		return "preparing"
	}
	return "installing"
}

// step saves where a request is and when to look again. The more columns are
// SQL assignments without parameters.
func (w *Worker) step(ctx context.Context, j job, r request, status, detail string, more ...string) error {
	wait := min(max(time.Since(r.StepAt)/4, minInstallWait), maxWait)
	if r.Status != status {
		wait = minInstallWait
	}
	return w.finish(ctx, j, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE certificate_requests SET status = $2, detail = $3, next_try_at = now() + $4::interval,
			step_at = CASE WHEN status = $2 THEN step_at ELSE now() END`+strings.Join(append([]string{""}, more...), ", ")+` WHERE id = $1`,
			r.ID, status, detail, wait)
		return err
	})
}

// change makes a change at the platform. Everything here is decided by what the
// platform says next, so a lost answer does no harm.
func (w *Worker) change(ctx context.Context, j job, r request, what string, do func(context.Context) error, more ...string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	err := do(ctx)
	var unsure *integrations.Unsure
	if err != nil && !errors.As(err, &unsure) {
		return w.fail(ctx, j, r, what+": "+err.Error())
	}
	return w.step(ctx, j, r, r.phase(), "", more...)
}

// ask waits for a person, unless they already said yes to the same question.
func (w *Worker) ask(ctx context.Context, j job, r request, question string, yes func() error) error {
	if r.Accepted == question {
		return yes()
	}
	return w.step(ctx, j, r, "needs_go_ahead", question)
}

// inHours does what makes a certificate go live, or waits for the hours in which
// that may happen. Those are read again each time, in case someone changes them.
func (w *Worker) inHours(ctx context.Context, j job, r request, do func() error) error {
	if r.LiveHours == nil {
		return do()
	}
	next, err := r.LiveHours.Next(time.Now())
	if err != nil {
		return w.fail(ctx, j, r, "The hours for going live are not valid: "+err.Error())
	}
	wait := time.Until(next)
	if wait <= 0 {
		return do()
	}
	return w.finish(ctx, j, func(tx pgx.Tx) error {
		// This is not the platform's delay, so the time it takes starts again.
		_, err := tx.Exec(ctx, `UPDATE certificate_requests SET status = 'installing', detail = $2, step_at = now(), next_try_at = now() + $3::interval
			WHERE id = $1`, r.ID, "It is ready, and goes live in the hours for that: "+r.LiveHours.String(), min(wait, maxWait))
		return err
	})
}

// prepare gets the signing request from the platform, which keeps the key.
func (w *Worker) prepare(ctx context.Context, j job, r request) error {
	s, i, ok, err := w.look(ctx, j, r)
	if !ok {
		return err
	}
	if i.ID != "" {
		if resumed, err := w.resume(ctx, j, r, i.ID); resumed || err != nil {
			return err
		}
	}
	switch i.State {
	case integrations.InstallIdle:
		if r.StartedAt == nil {
			return w.change(ctx, j, r, "The renewal could not be started",
				func(ctx context.Context) error { return s.Start(ctx, s.Place) }, "started_at = now()")
		}
		if time.Since(*r.StartedAt) > startWithin {
			return w.fail(ctx, j, r, s.Platform+" did not start the renewal")
		}
	case integrations.InstallAsks:
		if i.Question != integrations.AskBefore {
			return w.fail(ctx, j, r, "Someone already uploaded a certificate in "+s.Platform+". Finish or cancel that there first")
		}
		return w.ask(ctx, j, r, i.Detail, func() error {
			return w.change(ctx, j, r, "The warning could not be accepted", func(ctx context.Context) error { return s.Accept(ctx, s.Place, i) })
		})
	case integrations.InstallFailed:
		return w.fail(ctx, j, r, s.Platform+" cannot renew it: "+i.Detail)
	case integrations.InstallWants:
		csr, err := pick(i.Requests, r)
		if err != nil {
			return w.fail(ctx, j, r, s.Platform+": "+err.Error())
		}
		return w.prepared(ctx, j, r, i.ID, csr)
	}
	return w.step(ctx, j, r, "preparing", "")
}

// resume carries on where an earlier request stopped after it had uploaded its
// certificate, for example because someone was not ready to go live.
func (w *Worker) resume(ctx context.Context, j job, r request, change string) (resumed bool, err error) {
	var earlier uuid.UUID
	err = w.Store.QueryRow(ctx, `SELECT o.id FROM certificate_requests o JOIN managed_certificates m ON m.id = o.managed_id AND m.certificate_id <> o.certificate_id
		WHERE o.managed_id = $1 AND o.deployment_id = $2 AND o.change_id = $3 AND o.uploaded_at IS NOT NULL AND o.status IN ('failed', 'rejected') AND o.id <> $4
			AND still_wanted($4, o.certificate_id)
		ORDER BY o.created_at DESC LIMIT 1`, r.ManagedID, r.Deployment, change, r.ID).Scan(&earlier)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, w.finish(ctx, j, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE certificate_requests r SET csr = o.csr, public_key = o.public_key, change_id = o.change_id, chain = o.chain,
			certificate_id = o.certificate_id, uploaded_at = o.uploaded_at, status = 'installing', detail = '', step_at = now(), next_try_at = now()
			FROM certificate_requests o WHERE r.id = $1 AND o.id = $2`, r.ID, earlier)
		return err
	})
}

// pick chooses the signing request with the same type of key as before.
func pick(texts []string, r request) (*certs.Request, error) {
	var found *certs.Request
	family := func(keyType string) string { name, _, _ := strings.Cut(keyType, " "); return name }
	for _, text := range texts {
		csr, err := certs.ParseRequest([]byte(text))
		if err != nil {
			return nil, err
		}
		if found == nil || family(csr.KeyType) == family(r.KeyType) {
			found = csr
		}
	}
	if found == nil {
		return nil, errors.New("there is no signing request yet")
	}
	want, got := slices.Sorted(slices.Values(r.Names)), slices.Sorted(slices.Values(found.Names))
	if !slices.Equal(want, got) {
		return nil, fmt.Errorf("it asks for other names than the current certificate has: %s. Make them the same there first", strings.Join(found.Names, ", "))
	}
	return found, nil
}

func (w *Worker) prepared(ctx context.Context, j job, r request, change string, csr *certs.Request) error {
	return w.finish(ctx, j, func(tx pgx.Tx) error {
		// The CA may already have answered this very request, before a failure or
		// for a person. Then there is no need for another certificate.
		_, err := tx.Exec(ctx, `
			UPDATE certificate_requests r SET csr = $2, public_key = $3, change_id = $4, detail = '', step_at = now(), next_try_at = now(),
				certificate_id = c.id, status = CASE WHEN c.id IS NULL THEN 'queued' ELSE 'installing' END,
				chain = COALESCE((SELECT o.chain FROM certificate_requests o WHERE o.certificate_id = c.id AND o.chain <> '' LIMIT 1), '')
			FROM (SELECT 1) one LEFT JOIN LATERAL (SELECT id FROM certificates WHERE public_key = $3 AND revoked_at IS NULL AND still_wanted($1, id)
				AND not_after > (SELECT o.not_after FROM certificates o JOIN certificate_requests q ON q.replaces_id = o.id WHERE q.id = $1)
				ORDER BY not_after DESC LIMIT 1) c ON true
			WHERE r.id = $1`, r.ID, csr.PEM, csr.PublicKey, change)
		return err
	})
}

// install brings the new certificate to the platform and sees it through until
// the public gets it.
func (w *Worker) install(ctx context.Context, j job, r request) error {
	var cert, sha string
	var revoked bool
	if err := w.Store.QueryRow(ctx, `SELECT pem, sha256, revoked_at IS NOT NULL FROM certificates WHERE id = $1`, r.Certificate).
		Scan(&cert, &sha, &revoked); err != nil {
		return err
	}
	if revoked {
		return w.fail(ctx, j, r, "The new certificate was revoked before it was installed")
	}
	s, i, ok, err := w.look(ctx, j, r)
	if !ok {
		return err
	}
	if i.State == integrations.InstallIdle || i.ID != *r.Change {
		served, err := s.Serving(ctx, s.Place)
		switch {
		case ctx.Err() != nil:
			return context.Cause(ctx)
		case err != nil:
			return w.step(ctx, j, r, "installing", "The last look failed: "+err.Error())
		case slices.Contains(served, sha):
			return w.installed(ctx, j, r, s, served)
		case i.ID != "" && i.ID != *r.Change:
			return w.fail(ctx, j, r, "Something else was started in "+s.Platform+" meanwhile. Renew again once that is finished")
		case r.UploadedAt == nil:
			return w.fail(ctx, j, r, "The renewal was cancelled in "+s.Platform)
		case time.Since(r.StepAt) > serveWithin:
			return w.fail(ctx, j, r, s.Platform+" finished, but still serves another certificate")
		}
		return w.step(ctx, j, r, "installing", "")
	}
	switch i.State {
	case integrations.InstallWants:
		if r.UploadedAt != nil {
			if time.Since(*r.UploadedAt) > uploadWithin {
				return w.fail(ctx, j, r, s.Platform+" did not take the certificate")
			}
			break
		}
		upload := func() error {
			return w.change(ctx, j, r, "The certificate could not be uploaded",
				func(ctx context.Context) error { return s.Upload(ctx, s.Place, i.ID, cert, r.Chain) }, "uploaded_at = now()")
		}
		var doubts []string
		if r.Chain == "" {
			doubts = append(doubts, noChain)
		}
		if i.Unguarded && (len(doubts) > 0 || !r.GoesLive) {
			doubts = append(doubts, fmt.Sprintf(goesLiveAtOnce, s.Platform))
		}
		if i.Unguarded {
			now := upload
			upload = func() error { return w.inHours(ctx, j, r, now) }
		}
		if len(doubts) == 0 {
			return upload()
		}
		return w.ask(ctx, j, r, strings.Join(doubts, " "), upload)
	case integrations.InstallAsks:
		accept := func() error {
			return w.change(ctx, j, r, "The go-ahead could not be passed on", func(ctx context.Context) error { return s.Accept(ctx, s.Place, i) })
		}
		if i.Unguarded || i.Question == integrations.AskLive || i.Question == integrations.AskLiveWarning {
			now := accept
			accept = func() error { return w.inHours(ctx, j, r, now) }
		}
		// Anything on the test network is only known to be ours if we put it there.
		if r.UploadedAt == nil && i.Question != integrations.AskBefore {
			return w.fail(ctx, j, r, "Someone else uploaded a certificate in "+s.Platform+". Finish or cancel that there first")
		}
		if i.Question == integrations.AskLive && r.GoesLive {
			return accept()
		}
		return w.ask(ctx, j, r, i.Detail, accept)
	case integrations.InstallFailed:
		return w.fail(ctx, j, r, s.Platform+" could not install it: "+i.Detail)
	}
	return w.step(ctx, j, r, "installing", "")
}

func (w *Worker) installed(ctx context.Context, j job, r request, s site, served []string) error {
	return w.finish(ctx, j, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE certificate_requests SET status = 'installed', detail = '', step_at = now(), finished_at = now()
			WHERE id = $1`, r.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_certificates m SET certificate_id = $1, integration_id = CASE WHEN r.moves THEN r.integration_id ELSE m.integration_id END,
			profile = CASE WHEN r.moves THEN r.profile ELSE m.profile END, profile_name = CASE WHEN r.moves THEN r.profile_name ELSE m.profile_name END,
			fields = CASE WHEN r.moves THEN r.fields ELSE m.fields END
			FROM certificate_requests r WHERE r.id = $2 AND m.id = r.managed_id`, r.Certificate, r.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE deployments SET renewal_state = 'idle', renewal_detail = '', renewal_since = now() WHERE id = $1`, s.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE certificates SET owner_team_id = m.owner_team_id FROM managed_certificates m
			WHERE certificates.id = $1 AND m.id = $2 AND certificates.owner_team_id IS NULL`, r.Certificate, r.ManagedID); err != nil {
			return err
		}
		if err := saveServing(ctx, tx, s.ID, served, nil); err != nil {
			return err
		}
		return store.Audit(ctx, tx, Automatic, "certificate.installed", r.Names[0], map[string]any{"platform": s.Platform, "sha256": served})
	})
}
