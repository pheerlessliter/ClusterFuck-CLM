-- Certificates for exactly the same names belong together, whatever their key,
-- CA or dates. One without names has nothing to compare, so it stays alone.
CREATE FUNCTION names_group(certificate uuid, dns_names text[]) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN dns_names = '{}' THEN certificate::text ELSE md5(array_to_string(dns_names, ',')) END
$$;
CREATE INDEX certificates_names_group ON certificates (names_group(id, dns_names));

-- What knows a certificate now. An integration counts once, even if it lists the
-- certificate and also says where it is served.
CREATE FUNCTION certificate_sources(certificate uuid) RETURNS jsonb LANGUAGE sql STABLE AS $$
    SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', kind, 'name', name, 'live', places > 0, 'locationCount', places, 'lastSeen', last_seen)
                              ORDER BY places = 0, kind, name), '[]')
    FROM (
        SELECT k.kind, COALESCE(n.name, i.name, '') AS name, max(s.last_seen) AS last_seen,
               count(DISTINCT COALESCE(s.location_id, s.deployment_id)) FILTER (WHERE COALESCE(d.in_use, true)) AS places
        FROM sightings s
        LEFT JOIN locations l ON l.id = s.location_id
        LEFT JOIN scanners n ON n.id = l.scanner_id
        LEFT JOIN integrations i ON i.id = s.integration_id
        LEFT JOIN deployments d ON d.id = s.deployment_id
        CROSS JOIN LATERAL (SELECT CASE WHEN n.id IS NOT NULL THEN 'scanner' WHEN s.source = 'scan' THEN 'hostnames' ELSE s.source END AS kind) k
        WHERE s.certificate_id = certificate AND s.current
        GROUP BY k.kind, n.id, n.name, i.id, i.name
    ) x
$$;
