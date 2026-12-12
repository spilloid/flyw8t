CREATE TABLE hosted_workspace_owners (
    workspace_id uuid PRIMARY KEY REFERENCES organizations(hosted_workspace_id) ON DELETE CASCADE,
    issuer text NOT NULL,
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255)
);
CREATE INDEX hosted_workspace_owner_identity ON hosted_workspace_owners (issuer, subject);
