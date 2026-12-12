CREATE TABLE hosted_ticket_credentials (
    workspace_id uuid PRIMARY KEY REFERENCES organizations(hosted_workspace_id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    revision bigint NOT NULL CHECK (revision > 0)
);

CREATE TABLE hosted_ticket_handoffs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL REFERENCES organizations(hosted_workspace_id) ON DELETE RESTRICT,
    issuer text NOT NULL,
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    grant_revision bigint NOT NULL CHECK (grant_revision > 0),
    ticket_ref text NOT NULL CHECK (length(ticket_ref) BETWEEN 1 AND 160),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    session_id uuid UNIQUE REFERENCES support_sessions(id) ON DELETE RESTRICT
);
CREATE INDEX hosted_ticket_expiry ON hosted_ticket_handoffs (expires_at) WHERE session_id IS NULL;
