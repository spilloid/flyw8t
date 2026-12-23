-- Existing installations inherit Ask first. Endpoint approval is supplied
-- by the live, enrolled connection and is never inferred from these defaults.
CREATE SEQUENCE native_desktop_policy_revision AS bigint;

ALTER TABLE organizations
    ADD COLUMN desktop_approval_required boolean NOT NULL DEFAULT false,
    ADD COLUMN desktop_policy_revision bigint NOT NULL DEFAULT 0 CHECK (desktop_policy_revision >= 0);

ALTER TABLE devices
    ADD COLUMN desktop_unattended_allowed boolean NOT NULL DEFAULT false,
    ADD COLUMN desktop_policy_revision bigint NOT NULL DEFAULT 0 CHECK (desktop_policy_revision >= 0);
