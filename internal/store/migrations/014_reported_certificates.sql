-- Certificates that a platform describes but does not share. They have no
-- fingerprint, and disappear once the platform no longer lists them or the
-- certificate itself turns up.
ALTER TABLE certificates
    ALTER COLUMN sha256 DROP NOT NULL,
    ALTER COLUMN not_before DROP NOT NULL,
    -- The integration and the platform's own id.
    ADD COLUMN reported_key text UNIQUE,
    ADD CONSTRAINT certificates_known_by CHECK ((sha256 IS NULL) = (reported_key IS NOT NULL));
