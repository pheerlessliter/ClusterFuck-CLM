-- A place on a platform, such as Akamai, that serves a certificate and may
-- renew it by itself. The platform reports it; nothing here checks it.
CREATE TABLE deployments (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id   uuid NOT NULL REFERENCES integrations ON DELETE CASCADE,
    external_id      text NOT NULL,
    name             text NOT NULL,
    place            text NOT NULL,
    auto_renews      boolean NOT NULL,
    renewal_state    text NOT NULL CHECK (renewal_state IN ('idle', 'running', 'needs_action', 'failed')),
    renewal_detail   text NOT NULL,
    -- When the state or its detail last changed, to show how long it has been stuck.
    renewal_since    timestamptz NOT NULL DEFAULT now(),
    renewal_starts_at timestamptz,
    last_seen        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (integration_id, external_id)
);

ALTER TABLE sightings
    ADD COLUMN deployment_id uuid REFERENCES deployments ON DELETE CASCADE,
    DROP CONSTRAINT sightings_once,
    ADD CONSTRAINT sightings_once UNIQUE NULLS NOT DISTINCT (certificate_id, source, location_id, integration_id, deployment_id);
CREATE INDEX sightings_deployment ON sightings (deployment_id) WHERE current;

-- Same columns as before. A deployment now counts as a location.
CREATE OR REPLACE VIEW certificate_inventory AS
SELECT c.*,
       t.name AS owner_name,
       s.location_count,
       CASE
           WHEN s.location_count = 0 AND EXISTS (
               SELECT 1 FROM certificates n
               WHERE md5(n.name_key) = md5(c.name_key)
                 AND n.not_after >= c.not_after
                 AND (n.not_after, n.not_before) > (c.not_after, c.not_before)
                 AND n.revoked_at IS NULL
           ) THEN 'replaced'
           WHEN c.revoked_at IS NOT NULL THEN 'revoked'
           WHEN c.not_after <= now() THEN 'expired'
           WHEN c.not_after <= now() + LEAST(interval '30 days', (c.not_after - c.not_before) / 3) THEN 'expiring'
           ELSE 'valid'
       END AS status
FROM certificates c
LEFT JOIN teams t ON t.id = c.owner_team_id
CROSS JOIN LATERAL (
    SELECT count(DISTINCT COALESCE(location_id, deployment_id))::int AS location_count
    FROM sightings
    WHERE certificate_id = c.id AND current
) s;

CREATE VIEW deployment_inventory AS
SELECT d.*, i.name AS integration_name, c.certificates,
       d.renewal_state IN ('needs_action', 'failed') OR c.bad AS problem
FROM deployments d
JOIN integrations i ON i.id = d.integration_id
CROSS JOIN LATERAL (
    SELECT COALESCE(jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'notAfter', c.not_after, 'status', c.status)
                              ORDER BY c.not_after), '[]') AS certificates,
           COALESCE(bool_or(c.status IN ('expired', 'revoked')), false) AS bad
    FROM sightings s JOIN certificate_inventory c ON c.id = s.certificate_id
    WHERE s.deployment_id = d.id AND s.current
) c;
