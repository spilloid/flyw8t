-- The trusted desktop provider reserves one attempt before media can flow.
-- These records supply audit evidence only. They grant no endpoint access.
CREATE TABLE native_desktop_attempts (
    organization_id uuid NOT NULL,
    device_id uuid NOT NULL,
    attempt_id uuid PRIMARY KEY,
    connection_id uuid NOT NULL,
    technician_label text NOT NULL,
    binding jsonb NOT NULL CHECK (
        jsonb_typeof(binding) = 'object' AND
        coalesce(binding->>'attempt_id' = attempt_id::text, false)
    ),
    start_before timestamptz NOT NULL,
    state jsonb NOT NULL DEFAULT '"awaiting_endpoint"',
    FOREIGN KEY (organization_id, device_id) REFERENCES devices (organization_id, id) ON DELETE RESTRICT
);
