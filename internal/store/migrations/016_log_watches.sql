-- How far the public Certificate Transparency logs have been read, for each
-- domain that an integration watches.
CREATE TABLE log_watches (
    integration_id uuid NOT NULL REFERENCES integrations ON DELETE CASCADE,
    domain         text NOT NULL,
    -- Where the next read goes on. Empty means from the start.
    position       text NOT NULL DEFAULT '',
    -- Not read yet in this round. A round can take several syncs, because the
    -- number of questions per hour is limited.
    waiting        boolean NOT NULL DEFAULT true,
    -- Why it could not be read the last time, or empty.
    problem        text NOT NULL DEFAULT '',
    PRIMARY KEY (integration_id, domain)
);

-- A certificate in a log was issued, but nobody said that it is in use. Often
-- the log only has its precertificate. That is saved like a description by a
-- platform, without a fingerprint, but with its serial number and public key.
ALTER TABLE sightings
    DROP CONSTRAINT sightings_source_check,
    ADD CONSTRAINT sightings_source_check CHECK (source IN ('scan', 'import', 'integration', 'log')),
    DROP CONSTRAINT sightings_integration_check,
    ADD CONSTRAINT sightings_integration_check CHECK ((source IN ('integration', 'log')) = (integration_id IS NOT NULL));
CREATE INDEX certificates_serial ON certificates (serial);

-- Many certificates in the logs are left to end on purpose. One that nothing
-- else knows only deserves an alert if a team owns it.
ALTER VIEW alerts RENAME TO alerts_with_logged;
CREATE VIEW alerts AS
SELECT a.* FROM alerts_with_logged a
WHERE NOT (a.kind = 'certificate'
    AND EXISTS (SELECT 1 FROM certificates WHERE id = a.id AND owner_team_id IS NULL)
    AND EXISTS (SELECT 1 FROM sightings WHERE certificate_id = a.id)
    AND NOT EXISTS (SELECT 1 FROM sightings WHERE certificate_id = a.id AND source <> 'log'));
