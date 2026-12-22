-- Replacing many certificates before they end, for example because their CA is
-- about to revoke them.
CREATE TABLE replacements (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuers        text[] NOT NULL,
    note           text NOT NULL,
    -- Get the new certificates from this CA. If false, each one is renewed by
    -- the CA that it came from.
    moves          boolean NOT NULL,
    integration_id uuid REFERENCES integrations ON DELETE SET NULL,
    profile        text NOT NULL DEFAULT '',
    profile_name   text NOT NULL DEFAULT '',
    fields         jsonb NOT NULL DEFAULT '{}',
    status         text NOT NULL CHECK (status IN ('needs_approval', 'running', 'paused', 'finished', 'stopped', 'rejected')),
    detail         text NOT NULL DEFAULT '',
    requested_by   uuid REFERENCES users ON DELETE SET NULL,
    requester      text NOT NULL,
    decided_by     text,
    decision_note  text NOT NULL DEFAULT '',
    override       boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    decided_at     timestamptz,
    -- Failures before this do not pause it again.
    resumed_at     timestamptz NOT NULL DEFAULT now(),
    finished_at    timestamptz
);

ALTER TABLE certificate_requests
    ADD COLUMN replacement_id uuid REFERENCES replacements ON DELETE SET NULL,
    -- The new certificate comes from another CA. The managed certificate
    -- follows once that has worked.
    ADD COLUMN moves          boolean NOT NULL DEFAULT false,
    ADD COLUMN integration_id uuid REFERENCES integrations ON DELETE SET NULL,
    ADD COLUMN profile        text NOT NULL DEFAULT '',
    ADD COLUMN profile_name   text NOT NULL DEFAULT '',
    ADD COLUMN fields         jsonb NOT NULL DEFAULT '{}';
CREATE INDEX certificate_requests_replacement ON certificate_requests (replacement_id, status);

CREATE TABLE replacement_items (
    replacement_id uuid NOT NULL REFERENCES replacements ON DELETE CASCADE,
    position       int NOT NULL,
    certificate_id uuid NOT NULL REFERENCES certificates ON DELETE CASCADE,
    managed_id     uuid REFERENCES managed_certificates ON DELETE CASCADE, -- null if skipped
    request_id     uuid REFERENCES certificate_requests ON DELETE SET NULL, -- null until its turn
    skipped        text NOT NULL DEFAULT '', -- why it was left out from the start
    PRIMARY KEY (replacement_id, position)
);
CREATE INDEX replacement_items_certificate ON replacement_items (certificate_id);
CREATE INDEX replacement_items_managed ON replacement_items (managed_id);

-- Whether a request can use a certificate that was issued earlier. One from the
-- very CA that is being replaced only will do if it is newer than that decision.
CREATE FUNCTION still_wanted(request uuid, certificate uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM certificate_requests r JOIN replacements p ON p.id = r.replacement_id JOIN certificates c ON c.id = certificate
        WHERE r.id = request AND c.issuer = ANY (p.issuers) AND (p.moves OR c.first_seen < p.created_at))
$$;

-- Whether a certificate was replaced from here with one that is still good. That
-- one may end sooner, so the dates alone do not tell.
CREATE FUNCTION replaced_here(certificate uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM certificate_requests r JOIN certificates n ON n.id = r.certificate_id
        WHERE r.replaces_id = certificate AND r.status IN ('issued', 'installed') AND n.id <> certificate AND n.revoked_at IS NULL AND n.not_after > now())
$$;

-- As before, but what was replaced from here counts as replaced, whatever the dates.
CREATE OR REPLACE VIEW certificate_inventory AS
SELECT c.id, c.sha256, c.name, c.dns_names, c.name_key, c.subject, c.issuer, c.serial, c.not_before, c.not_after, c.key_type,
       c.signature_algorithm, c.pem, c.owner_team_id, c.first_seen, c.revoked_at,
       t.name AS owner_name,
       s.location_count,
       CASE
           WHEN s.location_count = 0 AND (EXISTS (
               SELECT 1 FROM certificates n
               WHERE md5(n.name_key) = md5(c.name_key)
                 AND n.not_after >= c.not_after
                 AND (n.not_after, n.not_before) > (c.not_after, c.not_before)
                 AND n.revoked_at IS NULL
                 AND NOT replaced_here(n.id)
           ) OR replaced_here(c.id)) THEN 'replaced'
           WHEN c.revoked_at IS NOT NULL THEN 'revoked'
           WHEN c.not_after <= now() THEN 'expired'
           WHEN c.not_after <= now() + LEAST(interval '30 days', (c.not_after - c.not_before) / 3) THEN 'expiring'
           ELSE 'valid'
       END AS status
FROM certificates c
LEFT JOIN teams t ON t.id = c.owner_team_id
CROSS JOIN LATERAL (
    SELECT count(DISTINCT COALESCE(x.location_id, x.deployment_id))::int AS location_count
    FROM sightings x LEFT JOIN deployments d ON d.id = x.deployment_id
    WHERE x.certificate_id = c.id AND x.current AND COALESCE(d.in_use, true)
) s;

CREATE VIEW replacement_progress AS
SELECT i.replacement_id, i.position, c.id AS certificate_id, c.name, c.not_after, c.owner_team_id, c.owner_name, i.managed_id, i.request_id,
       CASE WHEN moved AND i.request_id IS NOT NULL THEN m.certificate_id ELSE r.certificate_id END AS new_id,
       CASE
           WHEN i.skipped <> '' THEN 'skipped'
           WHEN moved AND i.request_id IS NULL THEN 'skipped'
           WHEN moved AND c.location_count > 0 THEN 'still_served'
           -- Nothing tells where it is used, so nothing tells that this is finished.
           WHEN moved AND r.status IS DISTINCT FROM 'installed' AND NOT EXISTS (
               SELECT 1 FROM sightings s
               WHERE s.certificate_id IN (c.id, m.certificate_id) AND COALESCE(s.location_id, s.deployment_id) IS NOT NULL) THEN 'not_seen'
           WHEN moved THEN 'done'
           WHEN i.request_id IS NULL THEN CASE WHEN p.status IN ('stopped', 'rejected') THEN 'skipped' ELSE 'pending' END
           WHEN r.status = 'needs_go_ahead' THEN 'needs_go_ahead'
           WHEN r.finished_at IS NOT NULL THEN 'failed'
           ELSE 'working'
       END AS state,
       CASE
           WHEN i.skipped <> '' THEN i.skipped
           WHEN moved AND i.request_id IS NULL THEN 'It was renewed separately in the meantime'
           WHEN moved THEN ''
           WHEN i.request_id IS NULL AND p.status = 'stopped' THEN 'This was stopped before its turn'
           WHEN r.status = 'rejected' THEN 'Stopped by ' || r.decided_by
           ELSE COALESCE(r.detail, '')
       END AS detail
FROM replacement_items i
JOIN replacements p ON p.id = i.replacement_id
JOIN certificate_inventory c ON c.id = i.certificate_id
LEFT JOIN managed_certificates m ON m.id = i.managed_id
LEFT JOIN certificate_requests r ON r.id = i.request_id
CROSS JOIN LATERAL (SELECT m.id IS NOT NULL AND m.certificate_id IS DISTINCT FROM i.certificate_id AS moved) x;

ALTER VIEW alerts RENAME TO single_alerts;
CREATE VIEW alerts AS
-- One alert stands for all the renewals of a replacement that is under way.
SELECT a.* FROM single_alerts a
WHERE NOT (a.kind = 'request' AND EXISTS (
    SELECT 1 FROM certificate_requests r JOIN replacements p ON p.id = r.replacement_id
    WHERE 'request:' || r.managed_id = a.key AND p.status IN ('running', 'paused')))
UNION ALL
SELECT 'replacement:' || p.id, 'replacement', p.id, 'Replacing ' || (SELECT count(*) FROM replacement_items WHERE replacement_id = p.id AND skipped = '') || ' certificates',
       CASE p.status
           WHEN 'needs_approval' THEN p.requester || ' asked for it. An operator must approve that.'
           WHEN 'paused' THEN p.detail
           ELSE n || ' of them wait for a go-ahead.'
       END,
       NULL, false, CASE p.status WHEN 'running' THEN 2 ELSE 3 END
FROM replacements p
CROSS JOIN LATERAL (SELECT count(*) AS n FROM certificate_requests WHERE replacement_id = p.id AND status = 'needs_go_ahead') w
WHERE p.status IN ('needs_approval', 'paused') OR p.status = 'running' AND n > 0
UNION ALL
SELECT 'override:' || p.id, 'replacement', p.id, 'Replacing many certificates',
       p.decided_by || ' approved their own request for it. Reason: ' || p.decision_note, NULL, false, 3
FROM replacements p WHERE p.override AND p.decided_at > now() - interval '1 day';
