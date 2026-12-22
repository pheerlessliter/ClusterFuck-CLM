package worker

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/hours"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
)

const (
	KindRequest = "certificate_request"

	// Automatic is the requester of renewals that nobody asked for.
	Automatic = "Automatic renewal"

	// How often to ask a CA about a request: often at first, then less.
	minWait, maxWait = 5 * time.Second, 15 * time.Minute
)

// scheduleRenewals starts the renewals whose workflow says so: when the time
// has come, or once the platform that serves it asks for a new one. It does so at most once a day: after a failure, a sync shows by then whether the CA
// issued one after all, and a CA with very short certificates is not flooded.
func (w *Worker) scheduleRenewals(ctx context.Context) error {
	_, err := w.Store.Exec(ctx, `
		INSERT INTO certificate_requests (managed_id, renewal, status, requester, replaces_id, installs, deployment_id)
		SELECT m.id, true, CASE WHEN f.second_person THEN 'needs_approval' ELSE 'queued' END, $1, c.id, d.id IS NOT NULL, d.id
		FROM managed_certificates m JOIN workflows f ON f.id = m.workflow_id AND f.automatic
			JOIN certificates c ON c.id = m.certificate_id
			JOIN integrations i ON i.id = m.integration_id AND i.enabled AND i.settings ->> $2 = $3
			LEFT JOIN deployments d ON d.id = install_target(c.id)
		WHERE c.revoked_at IS NULL
			-- Half of its life at the most, or a short-lived one would be renewed all the time.
			AND (c.not_after <= now() + CASE WHEN f.start_days IS NULL THEN LEAST(interval '30 days', (c.not_after - c.not_before) / 3)
				ELSE LEAST(f.start_days * interval '1 day', (c.not_after - c.not_before) / 2) END OR d.renewal_state = 'needs_action')
			AND NOT EXISTS (SELECT 1 FROM certificate_requests r WHERE r.managed_id = m.id
				AND (r.finished_at IS NULL OR r.finished_at > now() - interval '1 day'))
			-- Someone may have renewed it elsewhere. If it can be installed from
			-- here, that one still has to be.
			AND (d.id IS NOT NULL OR NOT EXISTS (SELECT 1 FROM certificates n WHERE md5(n.name_key) = md5(c.name_key)
				AND n.not_after > c.not_after AND n.revoked_at IS NULL AND NOT replaced_here(n.id)))
		ON CONFLICT DO NOTHING`, Automatic, integrations.IssuingSetting, integrations.IssuingOn)
	return err
}

type request struct {
	ID, ManagedID uuid.UUID
	Renewal       bool
	Status        string
	Names         []string
	KeyType       string
	Integration   *uuid.UUID
	Profile       string
	Fields        map[string]string
	Owner         *uuid.UUID
	CSR           *string
	PublicKey     *string
	ExternalID    *string
	SentAt        *time.Time
	Replaces      *string // the CA's id of the current certificate
	Installs      bool
	Deployment    *uuid.UUID
	Change        *string
	StartedAt     *time.Time
	UploadedAt    *time.Time
	StepAt        time.Time
	Accepted      string
	GoesLive      bool
	LiveHours     *hours.Hours
	Certificate   *uuid.UUID // the new one
	Chain         string
	Moves         bool // to another CA, which does not know the current one
}

// certificateRequest takes a request one step further.
func (w *Worker) certificateRequest(ctx context.Context, j job) error {
	rows, err := w.Store.Query(ctx, `
		SELECT r.id, m.id, r.renewal, r.status, m.names, m.key_type, x.integration_id, x.profile, x.fields, m.owner_team_id,
			r.csr, r.public_key, r.external_id, r.sent_at,
			(SELECT external_id FROM sightings s WHERE s.certificate_id = m.certificate_id AND s.integration_id = x.integration_id
				AND s.external_id IS NOT NULL LIMIT 1),
			r.installs, r.deployment_id, r.change_id, r.started_at, r.uploaded_at, r.step_at, r.accepted, f.goes_live, f.live_hours, r.certificate_id, r.chain, r.moves
		FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id
		JOIN workflows f ON f.id = m.workflow_id OR m.workflow_id IS NULL AND f.is_default
		CROSS JOIN LATERAL (SELECT r.integration_id, r.profile, r.fields WHERE r.moves
			UNION ALL SELECT m.integration_id, m.profile, m.fields WHERE NOT r.moves) x
		WHERE r.id = $1`, *j.RequestID)
	if err != nil {
		return err
	}
	r, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[request])
	if err != nil {
		return err
	}
	switch r.Status {
	case "queued":
		if r.Installs && r.CSR == nil {
			return w.prepare(ctx, j, r)
		}
		return w.send(ctx, j, r)
	case "preparing":
		return w.prepare(ctx, j, r)
	case "installing":
		return w.install(ctx, j, r)
	case "sending":
		return w.fail(ctx, j, r, "The server stopped while it was asking the CA. "+maybeIssued)
	case "waiting":
		return w.collect(ctx, j, r)
	}
	return w.finish(ctx, j, nil)
}

const maybeIssued = "The CA may have issued the certificate anyway. If it did, the next sync adds it here. Look in the CA before you ask again"

func (w *Worker) issuer(ctx context.Context, id *uuid.UUID) (integrations.Issuer, error) {
	if id == nil {
		return nil, errors.New("The integration with the CA was removed")
	}
	return Issuer(ctx, w.Store, w.Kinds, w.Secrets, *id)
}

func (w *Worker) send(ctx context.Context, j job, r request) error {
	order := integrations.Order{Reference: "ClusterFuck CLM request " + r.ID.String(), Names: r.Names, Profile: r.Profile, Fields: r.Fields}
	if r.Renewal && !r.Moves {
		if r.Replaces == nil {
			return w.fail(ctx, j, r, "The CA's record of the current certificate is not known, so there is nothing to renew")
		}
		order.Replaces = *r.Replaces
	}
	ca, err := w.issuer(ctx, r.Integration)
	if err != nil {
		return w.fail(ctx, j, r, err.Error())
	}
	if r.CSR == nil {
		csr, key, err := certs.NewRequest(r.Names, r.KeyType)
		if err != nil {
			return w.fail(ctx, j, r, err.Error())
		}
		// Saved before it is used, so that no certificate can lose its key.
		if _, err := w.Store.Exec(ctx, `UPDATE certificate_requests SET csr = $2, public_key = $3, private_key = $4 WHERE id = $1 AND csr IS NULL`,
			r.ID, csr.PEM, csr.PublicKey, w.Secrets.Seal(key, r.ID.String())); err != nil {
			return err
		}
		r.CSR = &csr.PEM
	}
	order.CSR = *r.CSR
	// From here on, this is asked at most once.
	tag, err := w.Store.Exec(ctx, `UPDATE certificate_requests SET status = 'sending', sent_at = now(), step_at = now() WHERE id = $1 AND status = 'queued'
		AND EXISTS (SELECT 1 FROM jobs WHERE id = $2 AND status = 'running' AND attempts = $3)`, r.ID, j.ID, j.Attempts)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	// Shutting down should not cut this short, because the answer would be lost.
	ask, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	p, err := ca.Request(ask, order)
	var unsure *integrations.Unsure
	switch {
	case errors.As(err, &unsure) || errors.Is(err, context.DeadlineExceeded):
		return w.fail(ask, j, r, err.Error()+". "+maybeIssued)
	case err != nil:
		return w.fail(ask, j, r, err.Error())
	case p.State == integrations.ProgressFailed:
		return w.fail(ask, j, r, p.Detail)
	}
	return w.finish(ask, j, func(tx pgx.Tx) error {
		_, err := tx.Exec(ask, `UPDATE certificate_requests SET status = 'waiting', external_id = $2, detail = $3, step_at = now(), next_try_at = now() + $4::interval
			WHERE id = $1`, r.ID, p.ExternalID, p.Detail, minWait)
		return err
	})
}

func (w *Worker) collect(ctx context.Context, j job, r request) error {
	ca, err := w.issuer(ctx, r.Integration)
	var p integrations.Progress
	if err == nil {
		p, err = ca.Progress(ctx, *r.ExternalID)
	}
	if proofs, ok := ca.(integrations.Validator); ok && err == nil {
		switch {
		case p.State == integrations.ProgressProven:
			p, err = proofs.Complete(ctx, *r.ExternalID, *r.CSR)
		case len(p.Records) > 0:
			p.Detail, err = w.prove(ctx, r, proofs, p.Records)
		}
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		// Asking again is harmless, so this never gives up.
		slog.Warn("certificate not collected", "request", r.ID, "error", err)
		p = integrations.Progress{State: integrations.ProgressWaiting, Detail: "The last look failed: " + err.Error()}
	}
	switch p.State {
	case integrations.ProgressFailed:
		return w.fail(ctx, j, r, p.Detail)
	case integrations.ProgressIssued:
		cert, chain, err := issued(p.PEM, *r.PublicKey)
		if err != nil {
			return w.fail(ctx, j, r, err.Error())
		}
		return w.finish(ctx, j, func(tx pgx.Tx) error {
			id, _, err := store.SaveCertificate(ctx, tx, cert)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO sightings (certificate_id, source, integration_id, external_id) VALUES ($1, 'integration', $2, $3)
				ON CONFLICT ON CONSTRAINT sightings_once DO UPDATE SET last_seen = now(), external_id = EXCLUDED.external_id`,
				id, r.Integration, p.CertificateID); err != nil {
				return err
			}
			if cas, err := certs.ParsePEM([]byte(chain)); err == nil {
				for _, c := range cas {
					if err := store.SaveCAs(ctx, tx, []*x509.Certificate{c.X509}); err != nil {
						return err
					}
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE certificate_requests SET chain = $2 WHERE id = $1`, r.ID, chain); err != nil {
				return err
			}
			return settle(ctx, tx, id, cert)
		})
	}
	wait := min(max(time.Since(*r.SentAt)/4, minWait), maxWait)
	return w.finish(ctx, j, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE certificate_requests SET detail = $2, next_try_at = now() + $3::interval WHERE id = $1`, r.ID, p.Detail, wait)
		return err
	})
}

// issued splits what the CA sent, and checks that it answers the request.
func issued(text, publicKey string) (cert *certs.Certificate, chain string, err error) {
	found := false
	for data := []byte(text); ; {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, "", fmt.Errorf("The certificate from the CA could not be read: %w", err)
		}
		found = true
		if c := certs.FromX509(parsed); c.PublicKey == publicKey {
			cert = c
		} else {
			chain += string(pem.EncodeToMemory(block))
		}
	}
	if !found {
		return nil, "", errors.New("The CA said that it issued the certificate, but did not send it")
	}
	if cert == nil {
		return nil, "", errors.New("The CA sent a certificate for another key")
	}
	return cert, chain, nil
}

// settle marks the request that a certificate answers as issued, if there is
// one. A sync also calls it, for requests whose answer was lost. If it is to be
// installed, that comes next.
func settle(ctx context.Context, tx pgx.Tx, id uuid.UUID, c *certs.Certificate) error {
	var managed uuid.UUID
	var requester string
	var request uuid.UUID
	var installs bool
	err := tx.QueryRow(ctx, `UPDATE certificate_requests SET certificate_id = $1, step_at = now(), next_try_at = now(),
			status = CASE WHEN NOT installs THEN 'issued' WHEN status = 'waiting' THEN 'installing' ELSE status END,
			detail = CASE WHEN installs AND status = 'failed' THEN 'The CA did issue the certificate, but it is not installed. Renewing again installs it' ELSE '' END,
			finished_at = CASE WHEN installs AND status = 'waiting' THEN NULL ELSE now() END
		WHERE id = (SELECT id FROM certificate_requests WHERE public_key = $2 AND status IN ('waiting', 'failed')
			AND (NOT installs OR certificate_id IS NULL) ORDER BY created_at DESC LIMIT 1)
		RETURNING id, managed_id, requester, installs`, id, c.PublicKey).Scan(&request, &managed, &requester, &installs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE certificates SET owner_team_id = m.owner_team_id FROM managed_certificates m
		WHERE certificates.id = $1 AND m.id = $2 AND certificates.owner_team_id IS NULL`, id, managed); err != nil {
		return err
	}
	if !installs {
		// The answer to an older request can arrive after that of a newer one.
		if _, err := tx.Exec(ctx, `UPDATE managed_certificates m SET certificate_id = $1, integration_id = CASE WHEN r.moves THEN r.integration_id ELSE m.integration_id END,
			profile = CASE WHEN r.moves THEN r.profile ELSE m.profile END, profile_name = CASE WHEN r.moves THEN r.profile_name ELSE m.profile_name END,
			fields = CASE WHEN r.moves THEN r.fields ELSE m.fields END
			FROM certificate_requests r WHERE r.id = $2 AND m.id = r.managed_id
				AND NOT EXISTS (SELECT 1 FROM certificate_requests later WHERE later.certificate_id = m.certificate_id AND later.created_at > r.created_at)`, id, request); err != nil {
			return err
		}
	}
	return store.Audit(ctx, tx, requester, "certificate.issued", c.Name, map[string]any{"sha256": c.SHA256})
}

func (w *Worker) fail(ctx context.Context, j job, r request, why string) error {
	return w.finish(ctx, j, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE certificate_requests SET status = 'failed', detail = $2, step_at = now(), finished_at = now()
			WHERE id = $1 AND finished_at IS NULL`, r.ID, why); err != nil {
			return err
		}
		return store.Audit(ctx, tx, Automatic, "certificate.request_failed", r.Names[0], map[string]any{"reason": why})
	})
}

// finish ends the job and saves its result, unless another worker has the job by now.
func (w *Worker) finish(ctx context.Context, j job, save func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, w.Store, func(tx pgx.Tx) error {
		if err := lockTarget(ctx, tx, j); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE jobs SET status = 'succeeded', error = NULL, finished_at = now()
			WHERE id = $1 AND status = 'running' AND attempts = $2`, j.ID, j.Attempts)
		if err != nil || tag.RowsAffected() == 0 || save == nil {
			return err
		}
		return save(tx)
	})
}
