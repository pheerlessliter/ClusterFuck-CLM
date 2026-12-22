-- Some platforms, such as Cloudflare and Netlify, say when a certificate ends
-- but do not share the certificate itself.
ALTER TABLE deployments
    ADD COLUMN names text[] NOT NULL DEFAULT '{}',
    ADD COLUMN ends_at timestamptz;

DROP VIEW deployment_inventory;
CREATE VIEW deployment_inventory AS
SELECT d.*, i.name AS integration_name, c.certificates,
       d.renewal_state IN ('needs_action', 'failed') OR c.bad OR COALESCE(d.ends_at <= now(), false) AS problem
FROM deployments d
JOIN integrations i ON i.id = d.integration_id
CROSS JOIN LATERAL (
    SELECT COALESCE(jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'notAfter', c.not_after, 'status', c.status)
                              ORDER BY c.not_after), '[]') AS certificates,
           COALESCE(bool_or(c.status IN ('expired', 'revoked')), false) AS bad
    FROM sightings s JOIN certificate_inventory c ON c.id = s.certificate_id
    WHERE s.deployment_id = d.id AND s.current
) c;
