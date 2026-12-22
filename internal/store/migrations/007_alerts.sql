-- One failed connection can be a blip, so an unreachable hostname is only an
-- alert when the next check fails too.
ALTER TABLE locations
    ADD COLUMN problem_since timestamptz,
    ADD COLUMN unreachable boolean NOT NULL DEFAULT false;
UPDATE locations SET problem_since = last_checked_at WHERE problem IS NOT NULL;

-- What each alert channel has already said, so that it speaks up again only
-- when something gets worse or is fixed.
CREATE TABLE alert_deliveries (
    integration_id uuid NOT NULL REFERENCES integrations ON DELETE CASCADE,
    key            text NOT NULL,
    stage          int NOT NULL,
    title          text NOT NULL,
    sent_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (integration_id, key)
);

-- Rises as the end comes closer. Each rise is worth another alert.
CREATE FUNCTION alert_stage(ends_at timestamptz) RETURNS int LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN ends_at <= now() THEN 6
        WHEN ends_at <= now() + interval '1 day' THEN 5
        WHEN ends_at <= now() + interval '3 days' THEN 4
        WHEN ends_at <= now() + interval '7 days' THEN 3
        WHEN ends_at <= now() + interval '14 days' THEN 2
        ELSE 1
    END
$$;

-- Everything that deserves an alert right now, once each.
CREATE VIEW alerts AS
-- Certificates that are ending. Those that a platform renews by itself only
-- count when that is late, and those with a stuck renewal are listed below.
SELECT 'certificate:' || c.id AS key, 'certificate' AS kind, c.id, c.name AS title,
       CASE WHEN c.location_count = 0 THEN 'No known location.'
            WHEN c.location_count = 1 THEN 'Used in 1 place.'
            ELSE 'Used in ' || c.location_count || ' places.' END
       || COALESCE(' Owner: ' || c.owner_name || '.', '') AS detail,
       c.not_after AS ends_at, c.status = 'revoked' AS revoked,
       CASE WHEN c.status = 'revoked' THEN 6 ELSE alert_stage(c.not_after) END AS stage
FROM certificate_inventory c
WHERE (c.location_count > 0 AND c.status IN ('expiring', 'expired', 'revoked')
       OR c.location_count = 0 AND c.status = 'expiring'
          AND NOT EXISTS (SELECT 1 FROM sightings s JOIN deployments d ON d.id = s.deployment_id
                          WHERE s.certificate_id = c.id AND s.current AND NOT d.in_use))
  AND NOT EXISTS (
      SELECT 1 FROM sightings s JOIN deployments d ON d.id = s.deployment_id
      WHERE s.certificate_id = c.id AND s.current AND d.in_use AND c.status = 'expiring'
        AND (d.renewal_state IN ('needs_action', 'failed')
             OR d.auto_renews AND c.not_after > now() + LEAST(interval '14 days', (c.not_after - c.not_before) / 6)))
UNION ALL
-- Renewals that are stuck, and certificates that a platform does not share.
SELECT 'deployment:' || d.id, 'deployment', d.id, d.name,
       concat_ws(' ', NULLIF(d.renewal_detail, ''), d.integration_name || ': ' || d.place || '.'),
       e.ends_at, false, GREATEST(1, alert_stage(e.ends_at))
FROM deployment_inventory d
CROSS JOIN LATERAL (
    SELECT COALESCE(d.ends_at, (SELECT min((c ->> 'notAfter')::timestamptz) FROM jsonb_array_elements(d.certificates) c)) AS ends_at
) e
WHERE d.in_use AND (d.renewal_state IN ('needs_action', 'failed')
                    OR d.ends_at <= now()
                    OR NOT d.auto_renews AND d.ends_at <= now() + interval '30 days')
UNION ALL
-- An expired certificate is already listed above.
SELECT 'location:' || l.id, 'location', l.id, l.host || ':' || l.port, l.problem || '.', NULL, false, 3
FROM locations l
WHERE l.problem IS NOT NULL AND l.problem <> 'The certificate has expired'
  AND (NOT l.unreachable OR l.last_checked_at > l.problem_since)
UNION ALL
SELECT 'domain:' || d.id, 'domain', d.id, d.domain,
       concat_ws(' ', 'Validated for ' || d.integration_name || '.',
                 'DNS records at ' || NULLIF(concat_ws(', ', NULLIF(d.provider, ''), d.place), '') || '.'),
       d.valid_until, false, alert_stage(d.valid_until)
FROM domain_inventory d WHERE d.status IN ('expiring', 'expired')
UNION ALL
-- A single failed sync usually fixes itself.
SELECT 'integration:' || i.id, 'integration', i.id, i.name, i.problem, NULL, false, 3
FROM integrations i
WHERE i.enabled AND i.problem IS NOT NULL AND COALESCE(i.last_success_at, i.created_at) < now() - interval '6 hours';
