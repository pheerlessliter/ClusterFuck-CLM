-- Public DNS zones that connected systems host.
CREATE TABLE dns_zones (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id uuid NOT NULL REFERENCES integrations ON DELETE CASCADE,
    external_id    text NOT NULL,
    name           text NOT NULL,
    place          text NOT NULL,
    nameservers    text[] NOT NULL,
    last_seen      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (integration_id, external_id)
);
CREATE INDEX dns_zones_name ON dns_zones (name);

-- What the public DNS says about each validated domain. An empty zone means
-- that it has no nameservers.
CREATE TABLE domain_dns (
    domain      text PRIMARY KEY,
    zone        text NOT NULL,
    nameservers text[] NOT NULL,
    provider    text NOT NULL,
    checked_at  timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE VIEW domain_inventory AS
SELECT d.*, i.name AS integration_name,
       CASE
           WHEN d.valid_until <= now() THEN 'expired'
           WHEN NOT d.validated THEN 'pending'
           WHEN d.valid_until <= now() + interval '30 days' THEN 'expiring'
           ELSE 'valid'
       END AS status,
       h.zone, h.provider, h.nameservers, z.integration_name AS dns_integration, NULLIF(z.place, '') AS place
FROM domain_validations d
JOIN integrations i ON i.id = d.integration_id
LEFT JOIN domain_dns h ON h.domain = d.domain
LEFT JOIN LATERAL (
    -- Several accounts can have a zone of the same name. The nameservers show
    -- which one the world uses.
    SELECT zi.name AS integration_name, dz.place
    FROM dns_zones dz JOIN integrations zi ON zi.id = dz.integration_id
    WHERE dz.name = h.zone AND dz.nameservers && h.nameservers
    ORDER BY zi.name, dz.place LIMIT 1
) z ON true;
