-- SHA-256 of the public key. It ties a certificate to the request it answers.
-- Null for certificates saved before this column, until they are seen again.
ALTER TABLE certificates ADD COLUMN public_key text;

-- A set of names that is renewed from here. Each renewal adds a certificate,
-- while the owner and the way to renew stay.
CREATE TABLE managed_certificates (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    names          text[] NOT NULL,
    key_type       text NOT NULL,
    -- Null once the integration is removed. Then it cannot be renewed.
    integration_id uuid REFERENCES integrations ON DELETE SET NULL,
    -- What was asked for. Empty for a certificate that was first made elsewhere.
    profile        text NOT NULL DEFAULT '',
    profile_name   text NOT NULL DEFAULT '',
    fields         jsonb NOT NULL DEFAULT '{}',
    automatic      boolean NOT NULL DEFAULT false,
    owner_team_id  uuid REFERENCES teams ON DELETE RESTRICT,
    -- The newest one. Null until the first is issued.
    certificate_id uuid UNIQUE REFERENCES certificates ON DELETE SET NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX managed_certificates_owner ON managed_certificates (owner_team_id);

CREATE TABLE certificate_requests (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    managed_id      uuid NOT NULL REFERENCES managed_certificates ON DELETE CASCADE,
    renewal         boolean NOT NULL,
    -- 'sending' is saved just before the CA is asked. Whatever is still in that
    -- state after a crash may or may not have arrived, so it is never repeated.
    status          text NOT NULL CHECK (status IN ('needs_approval', 'queued', 'sending', 'waiting', 'issued', 'failed', 'rejected')),
    detail          text NOT NULL DEFAULT '',
    requested_by    uuid REFERENCES users ON DELETE SET NULL, -- null if automatic
    requester       text NOT NULL,
    decided_by      text,
    decision_note   text NOT NULL DEFAULT '',
    -- An admin approved their own request.
    override        boolean NOT NULL DEFAULT false,
    idempotency_key text,
    csr             text,
    public_key      text,
    -- Encrypted with the master key. Null if the key was made elsewhere.
    private_key     bytea,
    external_id     text,
    -- The certificate that was renewed, and the one that came of it.
    replaces_id     uuid REFERENCES certificates ON DELETE SET NULL,
    certificate_id  uuid REFERENCES certificates ON DELETE SET NULL,
    chain           text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    decided_at      timestamptz,
    sent_at         timestamptz,
    finished_at     timestamptz,
    next_try_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (requested_by, idempotency_key)
);
CREATE UNIQUE INDEX certificate_requests_one_open ON certificate_requests (managed_id)
    WHERE status IN ('needs_approval', 'queued', 'sending', 'waiting');
CREATE INDEX certificate_requests_managed ON certificate_requests (managed_id, created_at);
CREATE INDEX certificate_requests_certificate ON certificate_requests (certificate_id);
CREATE INDEX certificate_requests_replaces ON certificate_requests (replaces_id);
CREATE INDEX certificate_requests_public_key ON certificate_requests (public_key);
CREATE INDEX certificate_requests_due ON certificate_requests (next_try_at) WHERE status IN ('queued', 'sending', 'waiting');

ALTER TABLE jobs ADD COLUMN request_id uuid REFERENCES certificate_requests ON DELETE CASCADE;
CREATE UNIQUE INDEX jobs_one_request ON jobs (request_id) WHERE status IN ('queued', 'running');

ALTER VIEW alerts RENAME TO monitoring_alerts;
CREATE VIEW alerts AS
SELECT * FROM monitoring_alerts
UNION ALL
-- Renewals that will not finish by themselves. A failed first request is not
-- here: whoever made it is still waiting for it.
SELECT 'request:' || m.id, 'request', COALESCE(m.certificate_id, m.id), m.names[1],
       CASE r.status
           WHEN 'needs_approval' THEN r.requester || ' asked to renew it. ' || COALESCE(t.name || ' or an operator', 'An operator') || ' must approve that.'
           WHEN 'failed' THEN 'Renewal failed. ' || r.detail || '.'
           ELSE 'The renewal has been waiting for ' || COALESCE(i.name, 'the CA') || ' for more than a day. ' || r.detail
       END,
       c.not_after, false, GREATEST(CASE r.status WHEN 'failed' THEN 3 ELSE 1 END, alert_stage(c.not_after))
FROM managed_certificates m
CROSS JOIN LATERAL (SELECT * FROM certificate_requests WHERE managed_id = m.id ORDER BY created_at DESC LIMIT 1) r
JOIN certificates c ON c.id = m.certificate_id
LEFT JOIN teams t ON t.id = m.owner_team_id
LEFT JOIN integrations i ON i.id = m.integration_id
WHERE r.renewal AND (r.status IN ('needs_approval', 'failed') OR r.status = 'waiting' AND r.sent_at < now() - interval '1 day')
UNION ALL
SELECT 'override:' || r.id, 'override', COALESCE(m.certificate_id, m.id), m.names[1],
       r.decided_by || ' approved their own request to renew it. Reason: ' || r.decision_note, NULL, false, 3
FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id
WHERE r.override AND r.decided_at > now() - interval '1 day';
