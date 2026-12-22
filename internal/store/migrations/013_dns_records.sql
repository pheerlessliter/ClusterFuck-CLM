-- TXT records that a CA wants to see before it issues a certificate.
CREATE TABLE dns_records (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id     uuid REFERENCES certificate_requests ON DELETE SET NULL,
    name           text NOT NULL, -- what the CA asked for
    value          text NOT NULL,
    -- Where the record goes. It differs from the name if that is an alias.
    target         text NOT NULL,
    -- The zone that this server writes to. Saved before it writes, so that the
    -- record is always removed again. Null if someone has to add it by hand.
    integration_id uuid REFERENCES integrations ON DELETE SET NULL,
    zone_id        text NOT NULL DEFAULT '',
    zone           text NOT NULL DEFAULT '',
    place          text NOT NULL DEFAULT '',
    written_at     timestamptz,
    seen_at        timestamptz,
    next_try_at    timestamptz NOT NULL DEFAULT now(), -- to remove it
    UNIQUE (request_id, name, value)
);
CREATE INDEX dns_records_target ON dns_records (target, value);
