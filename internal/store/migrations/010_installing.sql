-- The platform keeps the private key and waits for someone to bring it each
-- new certificate.
ALTER TABLE deployments ADD COLUMN installable boolean NOT NULL DEFAULT false;

-- Put new certificates in front of the public without asking first. A warning
-- from the platform still asks.
ALTER TABLE managed_certificates ADD COLUMN goes_live boolean NOT NULL DEFAULT false;

-- A renewal that ends with an installation. Its signing request comes from the
-- platform, and its certificate counts as the current one once it is served.
ALTER TABLE certificate_requests
    ADD COLUMN installs      boolean NOT NULL DEFAULT false,
    ADD COLUMN deployment_id uuid REFERENCES deployments ON DELETE SET NULL,
    ADD COLUMN change_id     text, -- the platform's own id of what is under way
    ADD COLUMN started_at    timestamptz, -- when the platform was asked to begin
    ADD COLUMN uploaded_at   timestamptz,
    ADD COLUMN step_at       timestamptz NOT NULL DEFAULT now(), -- when the status last changed
    -- The question that someone said yes to. Another one asks again.
    ADD COLUMN accepted      text NOT NULL DEFAULT '',
    DROP CONSTRAINT certificate_requests_status_check,
    ADD CONSTRAINT certificate_requests_status_check CHECK (status IN
        ('needs_approval', 'queued', 'preparing', 'sending', 'waiting', 'installing', 'needs_go_ahead', 'issued', 'installed', 'failed', 'rejected'));
CREATE INDEX certificate_requests_deployment ON certificate_requests (deployment_id);

DROP INDEX certificate_requests_one_open, certificate_requests_due;
CREATE UNIQUE INDEX certificate_requests_one_open ON certificate_requests (managed_id) WHERE finished_at IS NULL;
CREATE INDEX certificate_requests_due ON certificate_requests (next_try_at) WHERE finished_at IS NULL;

-- Where a renewal of a certificate would be installed, if anywhere.
CREATE FUNCTION install_target(certificate uuid) RETURNS uuid LANGUAGE sql STABLE AS $$
    SELECT d.id FROM sightings s JOIN deployments d ON d.id = s.deployment_id JOIN integrations i ON i.id = d.integration_id
    WHERE s.certificate_id = certificate AND s.current AND d.installable AND i.enabled AND i.settings ->> 'installing' = 'on'
    ORDER BY d.id LIMIT 1
$$;

DROP VIEW alerts;
CREATE VIEW alerts AS
-- A platform that waits for a certificate is not stuck while one is on its way.
SELECT a.* FROM monitoring_alerts a
WHERE NOT (a.kind = 'deployment' AND EXISTS (SELECT 1 FROM certificate_requests r WHERE r.deployment_id = a.id
    AND (r.finished_at IS NULL OR r.status = 'failed' AND r.finished_at > now() - interval '1 day')))
UNION ALL
-- Renewals that will not finish by themselves. A failed first request is not
-- here: whoever made it is still waiting for it.
SELECT 'request:' || m.id, 'request', COALESCE(m.certificate_id, m.id), m.names[1],
       CASE r.status
           WHEN 'needs_approval' THEN r.requester || ' asked to renew it. ' || COALESCE(t.name || ' or an operator', 'An operator') || ' must approve that.'
           WHEN 'needs_go_ahead' THEN 'The renewal waits for ' || COALESCE(t.name || ' or an operator', 'an operator') || ' to say yes. ' || r.detail
           WHEN 'failed' THEN 'Renewal failed. ' || r.detail || '.'
           WHEN 'waiting' THEN 'The renewal has been waiting for ' || COALESCE(i.name, 'the CA') || ' for more than a day. ' || r.detail
           ELSE 'The renewal has been waiting for ' || COALESCE(p.name, 'the platform') || ' for more than a day. ' || r.detail
       END,
       c.not_after, false,
       GREATEST(CASE r.status WHEN 'failed' THEN 3 WHEN 'needs_go_ahead' THEN 2 ELSE 1 END, alert_stage(c.not_after))
FROM managed_certificates m
CROSS JOIN LATERAL (SELECT * FROM certificate_requests WHERE managed_id = m.id ORDER BY created_at DESC LIMIT 1) r
JOIN certificates c ON c.id = m.certificate_id
LEFT JOIN teams t ON t.id = m.owner_team_id
LEFT JOIN integrations i ON i.id = m.integration_id
LEFT JOIN deployments d ON d.id = r.deployment_id
LEFT JOIN integrations p ON p.id = d.integration_id
WHERE r.renewal AND (r.status IN ('needs_approval', 'needs_go_ahead', 'failed')
    OR r.status IN ('preparing', 'waiting', 'installing') AND r.step_at < now() - interval '1 day')
UNION ALL
SELECT 'override:' || r.id, 'override', COALESCE(m.certificate_id, m.id), m.names[1],
       r.decided_by || ' approved their own request to renew it. Reason: ' || r.decision_note, NULL, false, 3
FROM certificate_requests r JOIN managed_certificates m ON m.id = r.managed_id
WHERE r.override AND r.decided_at > now() - interval '1 day';
