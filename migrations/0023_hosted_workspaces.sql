-- The workspace registry owns membership. Flyw8t stores the provisioned organization
-- and the registry's delegated view grants by the identity provider's stable subject.
ALTER TABLE organizations ADD COLUMN hosted_workspace_id uuid UNIQUE;

CREATE TABLE hosted_screen_view_grants (
    workspace_id uuid NOT NULL REFERENCES organizations(hosted_workspace_id) ON DELETE CASCADE,
    issuer text NOT NULL,
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (workspace_id, issuer, subject)
);
CREATE INDEX hosted_screen_view_identity ON hosted_screen_view_grants (issuer, subject);

ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check
    CHECK (role IN ('admin', 'technician', 'readonly', 'hosted_viewer'));
