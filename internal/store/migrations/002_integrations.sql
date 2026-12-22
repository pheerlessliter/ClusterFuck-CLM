CREATE TABLE integrations (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            text NOT NULL,
    name            text NOT NULL,
    enabled         boolean NOT NULL DEFAULT true,
    settings        jsonb NOT NULL,
    -- Encrypted with the master key, which is never in the database.
    secrets         bytea NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    next_sync_at    timestamptz NOT NULL DEFAULT now(),
    last_sync_at    timestamptz,
    last_success_at timestamptz,
    problem         text
);
CREATE UNIQUE INDEX integrations_name_key ON integrations (lower(name));

ALTER TABLE certificates ADD COLUMN revoked_at timestamptz;

ALTER TABLE sightings
    ADD COLUMN integration_id uuid REFERENCES integrations ON DELETE CASCADE,
    -- The integration's own id for the certificate.
    ADD COLUMN external_id text,
    DROP CONSTRAINT sightings_source_check,
    ADD CONSTRAINT sightings_source_check CHECK (source IN ('scan', 'import', 'integration')),
    ADD CONSTRAINT sightings_integration_check CHECK ((source = 'integration') = (integration_id IS NOT NULL)),
    DROP CONSTRAINT sightings_certificate_id_source_location_id_key,
    ADD CONSTRAINT sightings_once UNIQUE NULLS NOT DISTINCT (certificate_id, source, location_id, integration_id);
CREATE INDEX sightings_integration ON sightings (integration_id, external_id) WHERE integration_id IS NOT NULL;

ALTER TABLE jobs ADD COLUMN integration_id uuid REFERENCES integrations ON DELETE CASCADE;
CREATE UNIQUE INDEX jobs_one_sync ON jobs (integration_id) WHERE status IN ('queued', 'running');

-- Validation belongs to a CA, so one domain can appear once per integration.
CREATE TABLE domain_validations (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id uuid NOT NULL REFERENCES integrations ON DELETE CASCADE,
    external_id    text NOT NULL,
    domain         text NOT NULL,
    validated      boolean NOT NULL,
    valid_until    timestamptz,
    method         text NOT NULL,
    last_seen      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (integration_id, external_id)
);

CREATE VIEW domain_inventory AS
SELECT d.*, i.name AS integration_name,
       CASE
           WHEN d.valid_until <= now() THEN 'expired'
           WHEN NOT d.validated THEN 'pending'
           WHEN d.valid_until <= now() + interval '30 days' THEN 'expiring'
           ELSE 'valid'
       END AS status
FROM domain_validations d JOIN integrations i ON i.id = d.integration_id;

DROP VIEW certificate_inventory;
CREATE VIEW certificate_inventory AS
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
    SELECT count(DISTINCT location_id)::int AS location_count
    FROM sightings
    WHERE certificate_id = c.id AND current AND location_id IS NOT NULL
) s;
