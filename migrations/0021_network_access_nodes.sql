-- An operator opts an enrolled device in by associating it with an existing pinned probe.
ALTER TABLE network_collectors
    ADD COLUMN access_device_id uuid REFERENCES devices(id) ON DELETE SET NULL,
    ADD CONSTRAINT network_access_device_requires_pin
        CHECK (access_device_id IS NULL OR portglass_fingerprint IS NOT NULL);

CREATE UNIQUE INDEX network_collectors_one_access_device
    ON network_collectors(access_device_id)
    WHERE access_device_id IS NOT NULL AND revoked_at IS NULL;
