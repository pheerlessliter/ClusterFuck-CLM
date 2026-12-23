-- Who runs the nameservers of a zone, for a system that does not list them.
ALTER TABLE dns_zones ADD COLUMN provider text NOT NULL DEFAULT '';

-- Whether a zone is the one that the world uses, by what the public DNS says.
CREATE FUNCTION zone_in_use(z dns_zones, nameservers text[], provider text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN z.nameservers <> '{}' THEN z.nameservers && nameservers
        ELSE z.provider = ANY(string_to_array(provider, ' and ')) END
$$;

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
    SELECT zi.name AS integration_name, dz.place
    FROM dns_zones dz JOIN integrations zi ON zi.id = dz.integration_id
    WHERE dz.name = h.zone AND zone_in_use(dz, h.nameservers, h.provider)
    ORDER BY zi.name, dz.place LIMIT 1
) z ON true;

-- domain_dns has a row for each zone too.
CREATE VIEW zone_inventory AS
SELECT z.id, z.name, z.place, z.nameservers, i.name AS integration_name,
       h.nameservers AS public_nameservers, h.provider AS public_provider, h.checked_at,
       CASE
           WHEN h.domain IS NULL THEN 'unknown'
           WHEN h.zone <> z.name THEN 'undelegated'
           WHEN zone_in_use(z, h.nameservers, h.provider) THEN 'in_use'
           WHEN z.nameservers = '{}' AND z.provider = '' THEN 'unknown'
           ELSE 'elsewhere'
       END AS status
FROM dns_zones z
JOIN integrations i ON i.id = z.integration_id
LEFT JOIN domain_dns h ON h.domain = z.name;
