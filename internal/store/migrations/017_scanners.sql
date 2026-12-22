-- A small program that someone runs inside a network. It asks this server what
-- to scan and reports which certificates it found. Nothing connects to it.
CREATE TABLE scanners (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name            text NOT NULL,
    token_hash      bytea NOT NULL UNIQUE,
    enabled         boolean NOT NULL DEFAULT true,
    ranges          text[] NOT NULL,
    excluded        text[] NOT NULL,
    ports           text NOT NULL,
    per_second      int NOT NULL,
    scan_minutes    int NOT NULL,
    -- Which certificates that are new here go in the inventory.
    adds            text NOT NULL CHECK (adds IN ('all', 'issued', 'none')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    version         text NOT NULL DEFAULT '',
    last_seen_at    timestamptz,
    next_scan_at    timestamptz NOT NULL DEFAULT now(),
    -- The scan under way, if any. Everything before the position is done.
    scan_id         uuid,
    scan_position   bigint NOT NULL DEFAULT 0,
    scan_size       bigint NOT NULL,
    scan_started_at timestamptz,
    last_scan_at    timestamptz
);
CREATE UNIQUE INDEX scanners_name_key ON scanners (lower(name));

-- What a scanner finds is a location too, but this server never checks it by
-- itself: next_check_at is infinity. Two networks can use the same addresses,
-- so an address is only unique per scanner.
ALTER TABLE locations
    ADD COLUMN scanner_id uuid REFERENCES scanners ON DELETE CASCADE,
    -- What the DNS of that network calls the address.
    ADD COLUMN dns_name text NOT NULL DEFAULT '',
    -- Complete scans in a row that did not find it.
    ADD COLUMN missed int NOT NULL DEFAULT 0,
    -- Certificates served there that were not added to the inventory.
    ADD COLUMN left_out jsonb NOT NULL DEFAULT '[]',
    DROP CONSTRAINT locations_host_port_key,
    ADD CONSTRAINT locations_once UNIQUE NULLS NOT DISTINCT (host, port, scanner_id);
CREATE INDEX locations_scanner ON locations (scanner_id) WHERE scanner_id IS NOT NULL;

-- A scanner that was never started is not news.
CREATE VIEW scanner_alerts AS
SELECT 'scanner:' || id AS key, 'scanner' AS kind, id, name AS title,
       'This scanner has not connected for more than 6 hours.' AS detail,
       NULL::timestamptz AS ends_at, false AS revoked, 3 AS stage
FROM scanners WHERE enabled AND last_seen_at < now() - interval '6 hours';
