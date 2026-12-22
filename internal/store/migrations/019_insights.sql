-- Certificates of CAs, kept to know the whole chain of each certificate. They
-- come from servers, from CAs, from imports, and from the address that a
-- certificate gives for its own CA. They are not part of the inventory.
CREATE TABLE ca_certificates (
    sha256       text PRIMARY KEY,
    name         text NOT NULL, -- the same as certificates.issuer
    key_type     text NOT NULL,
    subject_hash text NOT NULL,
    subject_key  text NOT NULL, -- the subject key identifier, or empty
    ca_url       text NOT NULL,
    pem          text NOT NULL,
    -- 'public' if browsers trust it, 'private' if it leads to another root, and
    -- 'unknown' if a certificate in between is missing.
    trust        text NOT NULL DEFAULT 'unknown' CHECK (trust IN ('public', 'private', 'unknown')),
    -- A CA with a P-256 key that every chain from here to a public root needs, or empty.
    p256_ca      text NOT NULL DEFAULT '',
    first_seen   timestamptz NOT NULL DEFAULT now(),
    checked_at   timestamptz
);
CREATE INDEX ca_certificates_subject ON ca_certificates (subject_hash);

ALTER TABLE certificates
    -- Null for certificates saved before these columns, until they are read again.
    ADD COLUMN issuer_hash   text,
    ADD COLUMN authority_key text NOT NULL DEFAULT '', -- the authority key identifier, or empty
    ADD COLUMN ca_url        text NOT NULL DEFAULT '',
    ADD COLUMN self_signed   boolean NOT NULL DEFAULT false,
    -- Set once the signature of that CA has been checked.
    ADD COLUMN ca_sha256     text REFERENCES ca_certificates ON DELETE SET NULL;
CREATE INDEX certificates_without_ca ON certificates (issuer_hash) WHERE ca_sha256 IS NULL AND NOT self_signed;

-- Addresses of CA certificates that were tried, so that a broken one is left alone for a while.
CREATE TABLE ca_downloads (
    url         text PRIMARY KEY,
    next_try_at timestamptz NOT NULL
);

-- From this day, Chrome plans to stop trusting public CAs with P-256 keys.
CREATE FUNCTION p256_ends() RETURNS timestamptz LANGUAGE sql IMMUTABLE AS $$ SELECT timestamptz '2027-03-15 00:00:00+00' $$;

-- The certificates that insights are about. Left out are those that were
-- replaced, those that have ended or were revoked and are not seen anywhere, and
-- those that only the public logs know, unless a team owns them.
CREATE VIEW insight_certificates AS
SELECT i.id, i.name, i.issuer, i.not_before, i.not_after, i.key_type, i.signature_algorithm, i.revoked_at, i.owner_team_id, i.owner_name,
       i.location_count, i.status, c.self_signed, c.issuer_hash IS NULL AND c.pem = '' AS described, c.ca_sha256 IS NOT NULL AS has_ca,
       CASE WHEN c.self_signed THEN 'private' ELSE COALESCE(a.trust, 'unknown') END AS trust,
       CASE WHEN a.trust = 'public' THEN a.p256_ca ELSE '' END AS p256_ca,
       CASE
           WHEN EXISTS (SELECT 1 FROM managed_certificates m JOIN workflows w ON w.id = m.workflow_id
                        WHERE m.certificate_id = i.id AND w.automatic AND m.integration_id IS NOT NULL) THEN 'clm'
           WHEN p.automatic THEN 'platform'
           ELSE 'manual'
       END AS rotation,
       p.by_hand
FROM certificate_inventory i
JOIN certificates c ON c.id = i.id
LEFT JOIN ca_certificates a ON a.sha256 = c.ca_sha256
CROSS JOIN LATERAL (
    -- Automatic only if every platform that serves it renews it by itself.
    SELECT bool_and(d.auto_renews) AS automatic, min(n.name || ': ' || d.name) FILTER (WHERE NOT d.auto_renews) AS by_hand
    FROM sightings s JOIN deployments d ON d.id = s.deployment_id JOIN integrations n ON n.id = d.integration_id
    WHERE s.certificate_id = i.id AND s.current AND d.in_use
) p
WHERE i.status <> 'replaced'
  AND (i.location_count > 0 OR i.status NOT IN ('expired', 'revoked'))
  AND (i.location_count > 0 OR i.owner_team_id IS NOT NULL
       OR NOT EXISTS (SELECT 1 FROM sightings WHERE certificate_id = i.id)
       OR EXISTS (SELECT 1 FROM sightings WHERE certificate_id = i.id AND source <> 'log'));

-- What is wrong with each of them, and why. One without findings has a row too,
-- where the check is null.
CREATE VIEW insight_findings AS
SELECT i.*, f.check_id, f.severity, f.detail
FROM insight_certificates i
CROSS JOIN LATERAL (
    SELECT CASE i.location_count WHEN 1 THEN '1 place' ELSE i.location_count || ' places' END AS places,
           -- The ones that renew by themselves only count when that is late, as for alerts.
           i.status = 'expiring' AND (i.rotation = 'manual' OR i.not_after <= now() + LEAST(interval '14 days', (i.not_after - i.not_before) / 6)) AS ends_soon
) x
LEFT JOIN LATERAL (
    SELECT 'expired' AS check_id, 'critical' AS severity, 'It has ended and is still served in ' || x.places AS detail WHERE i.status = 'expired'
    UNION ALL
    SELECT 'revoked', 'critical', 'It was revoked and is still served in ' || x.places WHERE i.status = 'revoked'
    UNION ALL
    SELECT 'expiring', CASE WHEN i.not_after <= now() + interval '7 days' THEN 'critical' ELSE 'warning' END,
           CASE i.rotation WHEN 'manual' THEN 'Nothing is known to renew it by itself' ELSE 'It should have renewed by itself by now' END
           || CASE WHEN i.location_count > 0 THEN ', and it is served in ' || x.places ELSE '' END
    WHERE x.ends_soon
    UNION ALL
    SELECT 'p256_ca', CASE WHEN i.not_after > p256_ends() OR now() >= p256_ends() THEN 'critical' ELSE 'warning' END,
           'Its chain needs ' || i.p256_ca || ', a CA with a P-256 key. ' ||
           CASE WHEN i.not_after > p256_ends() OR now() >= p256_ends() THEN 'Replace it with one from another CA'
                ELSE 'It ends before Chrome changes, but the next one must come from another CA' END
    WHERE i.p256_ca <> ''
    UNION ALL
    SELECT 'weak_crypto', 'warning',
           CASE WHEN i.key_type ~ '^RSA ' THEN i.key_type || ' key, which is too short' ELSE 'Signed with ' || i.signature_algorithm || ', which is broken' END
    WHERE CASE WHEN i.key_type ~ '^RSA [0-9]+$' THEN substr(i.key_type, 5)::int < 2048 ELSE false END
       OR NOT i.self_signed AND i.signature_algorithm ~* '(sha1|sha-1|md5)'
    UNION ALL
    SELECT 'chain_unknown', 'info',
           CASE WHEN i.described THEN 'The platform only describes it. A hostname check or the Certificate Transparency logs can fill this in'
                WHEN NOT i.has_ca THEN 'The certificate of its CA was not found. Import it to complete the chain'
                ELSE 'Its chain does not reach a root that is known here. For a private CA, import the root' END
    WHERE i.trust = 'unknown'
    UNION ALL
    SELECT 'no_owner', 'info', 'No team owns it' WHERE i.owner_team_id IS NULL
    UNION ALL
    SELECT 'not_seen', 'info', 'Nothing here sees it being served' WHERE i.location_count = 0
) f ON true;

-- The worst that is known about each.
CREATE VIEW insight_health AS
SELECT id, issuer, key_type, not_after, owner_team_id, owner_name, rotation, trust,
       CASE WHEN bool_or(severity = 'critical') THEN 'critical'
            WHEN bool_or(severity = 'warning') THEN 'warning'
            WHEN bool_or(check_id = 'chain_unknown') THEN 'unknown'
            ELSE 'healthy' END AS health
FROM insight_findings
GROUP BY id, issuer, key_type, not_after, owner_team_id, owner_name, rotation, trust;

-- One row a day, to show how things change. There is nothing from before this.
CREATE TABLE insight_days (
    day      date PRIMARY KEY,
    critical int NOT NULL,
    warning  int NOT NULL,
    unknown  int NOT NULL,
    healthy  int NOT NULL,
    clm      int NOT NULL,
    platform int NOT NULL,
    manual   int NOT NULL
);

-- What CAs reported about themselves, or others about them, in Mozilla's
-- public bug tracker.
CREATE TABLE ca_incidents (
    bug        int PRIMARY KEY,
    ca         text NOT NULL,
    title      text NOT NULL,
    severity   text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    topics     text[] NOT NULL,
    late       boolean NOT NULL, -- certificates were revoked too late
    opened_at  timestamptz NOT NULL,
    closed_at  timestamptz, -- null while it is open
    changed_at timestamptz NOT NULL
);
CREATE INDEX ca_incidents_ca ON ca_incidents (ca, opened_at);

-- Always one row.
CREATE TABLE ca_incident_reads (
    one             boolean PRIMARY KEY DEFAULT true CHECK (one),
    next_read_at    timestamptz NOT NULL DEFAULT now(),
    last_success_at timestamptz,
    problem         text NOT NULL DEFAULT ''
);
INSERT INTO ca_incident_reads DEFAULT VALUES;

-- What is wrong other than with a certificate. A served certificate that has
-- ended or was revoked is already among those above.
CREATE VIEW insight_places AS
SELECT 'platforms' AS check_id, 'deployment' AS kind, d.id, d.name,
       CASE WHEN d.renewal_state IN ('needs_action', 'failed')
            THEN COALESCE(NULLIF(d.renewal_detail, ''), CASE d.renewal_state WHEN 'failed' THEN 'The renewal failed' ELSE 'The renewal waits for someone' END)
            ELSE 'The certificate there has ended' END || '. ' || d.place AS detail,
       CASE WHEN d.renewal_state = 'failed' OR d.ends_at <= now() THEN 'critical' ELSE 'warning' END AS severity,
       d.ends_at, i.name AS integration_name
FROM deployments d JOIN integrations i ON i.id = d.integration_id
WHERE d.in_use AND (d.renewal_state IN ('needs_action', 'failed') OR d.ends_at <= now())
UNION ALL
SELECT 'hostnames', 'hostname', id, host || ':' || port, problem, 'warning', NULL, NULL
FROM locations WHERE problem IS NOT NULL AND problem <> 'The certificate has expired'
UNION ALL
SELECT 'domains', 'domain', id, domain,
       CASE status WHEN 'expired' THEN 'The validation has ended, so nothing can be issued for it' ELSE 'The validation ends soon' END
       || COALESCE('. DNS records at ' || NULLIF(concat_ws(', ', NULLIF(provider, ''), place), ''), ''),
       CASE status WHEN 'expired' THEN 'critical' ELSE 'warning' END, valid_until, integration_name
FROM domain_inventory WHERE status IN ('expired', 'expiring')
UNION ALL
SELECT 'integrations', 'integration', id, name, problem, 'warning', NULL, name
FROM integrations WHERE enabled AND problem IS NOT NULL;
