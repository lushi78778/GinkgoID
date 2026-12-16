-- GinkgoID 2.0 SQLite 基线（版本 1）。
-- 只包含双库纵向原型与迁移器所需实体；后续结构变更通过更高版本迁移追加，已发布文件不可修改。

CREATE TABLE instance_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    instance_id BLOB NOT NULL CHECK (length(instance_id) = 16),
    issuer TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    subject BLOB NOT NULL UNIQUE CHECK (length(subject) = 16),
    username TEXT NOT NULL,
    username_key TEXT NOT NULL UNIQUE COLLATE BINARY,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending', 'active', 'disabled', 'closing', 'deleted')),
    security_version INTEGER NOT NULL DEFAULT 0 CHECK (security_version >= 0),
    policy_version INTEGER NOT NULL DEFAULT 0 CHECK (policy_version >= 0),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE user_emails (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    binding_id BLOB NOT NULL UNIQUE CHECK (length(binding_id) = 16),
    address TEXT NOT NULL,
    address_key TEXT NOT NULL UNIQUE COLLATE BINARY,
    verified_at INTEGER NOT NULL
) STRICT;

CREATE TABLE clients (
    client_id TEXT PRIMARY KEY,
    secret_digest BLOB NOT NULL CHECK (length(secret_digest) = 32),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'deleted')),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE authorization_codes (
    id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    client_id TEXT NOT NULL REFERENCES clients(client_id),
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    pkce_challenge TEXT NOT NULL CHECK (length(pkce_challenge) = 43),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    used_at INTEGER,
    invalidated_at INTEGER,
    CHECK (used_at IS NULL OR invalidated_at IS NULL)
) STRICT;

CREATE INDEX codes_client_idx ON authorization_codes(client_id);
CREATE INDEX codes_user_idx ON authorization_codes(user_id);
CREATE INDEX codes_exp_idx ON authorization_codes(expires_at);
