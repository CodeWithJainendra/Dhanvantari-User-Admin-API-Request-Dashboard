CREATE TABLE IF NOT EXISTS users_auth (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  status TEXT NOT NULL,
  username TEXT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT NULL,
  city TEXT NULL,
  aadhaar_json JSONB NULL,
  password_hash TEXT NOT NULL,
  password_salt TEXT NULL,
  password_nonce TEXT NULL,
  password_algorithm TEXT NULL,
  failed_login_count INTEGER NOT NULL DEFAULT 0,
  locked_until_ms BIGINT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  approved_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS users_auth_username_unique
  ON users_auth (username)
  WHERE username IS NOT NULL;

CREATE TABLE IF NOT EXISTS sessions_auth (
  id TEXT PRIMARY KEY,
  session_json JSONB NOT NULL,
  expires_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_auth_expires_idx
  ON sessions_auth (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_clients (
  client_id TEXT PRIMARY KEY,
  client_secret_hash TEXT NULL,
  redirect_uris JSONB NOT NULL,
  allowed_scopes JSONB NOT NULL,
  confidential BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_consents (
  consent_key TEXT PRIMARY KEY,
  user_sub TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scopes JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
  code_hash TEXT PRIMARY KEY,
  user_json JSONB NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  nonce TEXT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL,
  auth_time BIGINT NOT NULL,
  amr JSONB NOT NULL,
  acr TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  used_at_ms BIGINT NULL,
  revoked_at_ms BIGINT NULL
);

CREATE INDEX IF NOT EXISTS oidc_auth_codes_expiry_idx
  ON oidc_auth_codes (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_par_requests (
  request_uri TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  params_json JSONB NOT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  used_at_ms BIGINT NULL
);

CREATE INDEX IF NOT EXISTS oidc_par_expiry_idx
  ON oidc_par_requests (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_access_tokens (
  token_hash TEXT PRIMARY KEY,
  user_json JSONB NOT NULL,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  family_id TEXT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT NULL
);

CREATE INDEX IF NOT EXISTS oidc_access_tokens_expiry_idx
  ON oidc_access_tokens (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  user_json JSONB NOT NULL,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  auth_time BIGINT NOT NULL,
  amr JSONB NOT NULL,
  acr TEXT NOT NULL,
  family_id TEXT NOT NULL,
  parent_token_hash TEXT NULL,
  used_at_ms BIGINT NULL,
  rotated_to_hash TEXT NULL,
  compromised_at_ms BIGINT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT NULL
);

CREATE INDEX IF NOT EXISTS oidc_refresh_tokens_family_idx
  ON oidc_refresh_tokens (family_id);

CREATE INDEX IF NOT EXISTS oidc_refresh_tokens_expiry_idx
  ON oidc_refresh_tokens (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_signing_keys (
  kid TEXT PRIMARY KEY,
  private_jwk JSONB NOT NULL,
  public_jwk JSONB NOT NULL,
  status TEXT NOT NULL,
  activated_at_ms BIGINT NULL,
  retire_at_ms BIGINT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_meta (
  id SMALLINT PRIMARY KEY,
  active_signing_kid TEXT NULL
);

INSERT INTO oidc_meta (id, active_signing_kid)
VALUES (1, NULL)
ON CONFLICT (id) DO NOTHING;
