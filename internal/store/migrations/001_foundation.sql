CREATE TABLE users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username      text NOT NULL,
    display_name  text NOT NULL,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('viewer', 'member', 'operator', 'admin')),
    disabled      boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_username_key ON users (lower(username));

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_user_id ON sessions (user_id);

CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    role         text NOT NULL CHECK (role IN ('viewer', 'member', 'operator', 'admin')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz
);

CREATE TABLE teams (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX teams_name_key ON teams (lower(name));

CREATE TABLE team_members (
    team_id uuid NOT NULL REFERENCES teams ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_user_id ON team_members (user_id);

-- One row per issued certificate, whatever found it.
CREATE TABLE certificates (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sha256              text NOT NULL UNIQUE,
    name                text NOT NULL,
    dns_names           text[] NOT NULL,
    -- Sorted lowercase names. Certificates that share it replace one another.
    name_key            text NOT NULL,
    subject             text NOT NULL,
    issuer              text NOT NULL,
    serial              text NOT NULL,
    not_before          timestamptz NOT NULL,
    not_after           timestamptz NOT NULL,
    key_type            text NOT NULL,
    signature_algorithm text NOT NULL,
    pem                 text NOT NULL,
    owner_team_id       uuid REFERENCES teams ON DELETE RESTRICT,
    first_seen          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX certificates_not_after ON certificates (not_after);
-- Hashed because a certificate can carry more names than a btree entry can hold.
CREATE INDEX certificates_name_key ON certificates (md5(name_key), not_after);
CREATE INDEX certificates_owner ON certificates (owner_team_id);

CREATE TABLE locations (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    host            text NOT NULL,
    port            integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    created_by      uuid REFERENCES users ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    next_check_at   timestamptz NOT NULL DEFAULT now(),
    last_checked_at timestamptz,
    problem         text,
    UNIQUE (host, port)
);
CREATE INDEX locations_next_check ON locations (next_check_at);

CREATE TABLE sightings (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id uuid NOT NULL REFERENCES certificates ON DELETE CASCADE,
    source         text NOT NULL CHECK (source IN ('scan', 'import')),
    location_id    uuid REFERENCES locations ON DELETE CASCADE,
    first_seen     timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz NOT NULL DEFAULT now(),
    current        boolean NOT NULL DEFAULT true,
    UNIQUE NULLS NOT DISTINCT (certificate_id, source, location_id)
);
CREATE INDEX sightings_location ON sightings (location_id) WHERE current;

CREATE TABLE jobs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text NOT NULL,
    location_id  uuid REFERENCES locations ON DELETE CASCADE,
    status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    attempts     integer NOT NULL DEFAULT 0,
    -- A running job whose lock has expired belonged to a process that died.
    locked_until timestamptz,
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz
);
CREATE INDEX jobs_pending ON jobs (created_at) WHERE status IN ('queued', 'running');
-- At most one unfinished check per location.
CREATE UNIQUE INDEX jobs_one_check ON jobs (location_id) WHERE status IN ('queued', 'running');

CREATE TABLE audit_events (
    id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at     timestamptz NOT NULL DEFAULT now(),
    actor  text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'
);
CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END $$;
CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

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
           ) THEN 'replaced'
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
