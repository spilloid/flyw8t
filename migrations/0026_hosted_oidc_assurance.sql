ALTER TABLE sessions ADD COLUMN provider_mfa_verified boolean NOT NULL DEFAULT false
    CHECK (NOT provider_mfa_verified OR auth_method = 'oidc');
