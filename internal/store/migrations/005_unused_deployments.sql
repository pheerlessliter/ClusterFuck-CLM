-- AWS stores certificates that nothing serves. Those are worth knowing about,
-- but they are not a location, and nothing breaks when they end.
ALTER TABLE deployments ADD COLUMN in_use boolean NOT NULL DEFAULT true;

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
    SELECT count(DISTINCT COALESCE(x.location_id, x.deployment_id))::int AS location_count
    FROM sightings x LEFT JOIN deployments d ON d.id = x.deployment_id
    WHERE x.certificate_id = c.id AND x.current AND COALESCE(d.in_use, true)
) s;

DROP VIEW deployment_inventory;
CREATE VIEW deployment_inventory AS
SELECT d.*, i.name AS integration_name, c.certificates,
       d.in_use AND (d.renewal_state IN ('needs_action', 'failed') OR c.bad OR COALESCE(d.ends_at <= now(), false)) AS problem
FROM deployments d
JOIN integrations i ON i.id = d.integration_id
CROSS JOIN LATERAL (
    SELECT COALESCE(jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'notAfter', c.not_after, 'status', c.status)
                              ORDER BY c.not_after), '[]') AS certificates,
           COALESCE(bool_or(c.status IN ('expired', 'revoked')), false) AS bad
    FROM sightings s JOIN certificate_inventory c ON c.id = s.certificate_id
    WHERE s.deployment_id = d.id AND s.current
) c;
