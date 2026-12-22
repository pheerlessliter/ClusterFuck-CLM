-- How a certificate gets renewed. The steps are always the same; a workflow
-- sets what happens at each one. Changes apply to renewals under way too.
CREATE TABLE workflows (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL,
    -- Start by itself: this many days before the end, or when a certificate
    -- counts as expiring if there is no number.
    automatic     boolean NOT NULL,
    start_days    int CHECK (start_days BETWEEN 1 AND 90),
    -- Someone else has to approve, even if your own team owns the certificate.
    second_person boolean NOT NULL,
    -- Go live without asking first. A warning still asks.
    goes_live     boolean NOT NULL,
    -- The only hours for going live: {"days": [0], "from": "22:00", "to": "04:00", "zone": "UTC"}
    live_hours    jsonb,
    -- Only admins put certificates in or take them out.
    admin_only    boolean NOT NULL DEFAULT false,
    -- For certificates without a workflow of their own. That can be everything a
    -- CA ever issued, so it must not start by itself.
    is_default    boolean NOT NULL DEFAULT false CHECK (NOT (is_default AND automatic)),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX workflows_name ON workflows (lower(name));
CREATE UNIQUE INDEX workflows_one_default ON workflows (is_default) WHERE is_default;

INSERT INTO workflows (name, automatic, second_person, goes_live, is_default) VALUES
    ('By hand', false, false, false, true),
    ('Automatic, asks before going live', true, false, false, false),
    ('Fully automatic', true, false, true, false);
INSERT INTO workflows (name, automatic, second_person, goes_live)
    SELECT 'By hand, goes live without asking', false, false, true WHERE EXISTS (SELECT 1 FROM managed_certificates WHERE goes_live AND NOT automatic);

-- Null means the default one.
ALTER TABLE managed_certificates ADD COLUMN workflow_id uuid REFERENCES workflows ON DELETE RESTRICT;
UPDATE managed_certificates m SET workflow_id = w.id FROM workflows w
    WHERE w.automatic = m.automatic AND w.goes_live = m.goes_live AND NOT w.is_default;
ALTER TABLE managed_certificates DROP COLUMN automatic, DROP COLUMN goes_live;
CREATE INDEX managed_certificates_workflow ON managed_certificates (workflow_id);
