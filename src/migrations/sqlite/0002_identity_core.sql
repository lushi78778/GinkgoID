-- GinkgoID 2.0 SQLite 迁移 0002：身份核心（密码、角色、账号策略、允许客户端、邮箱挑战、安全预算、管理员设置令牌）。

CREATE TABLE user_passwords (
    user_id INTEGER NOT NULL PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encoded_hash TEXT NOT NULL CHECK (length(encoded_hash) > 0),
    changed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('admin')),
    granted_at INTEGER NOT NULL,
    granted_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (user_id, role)
) STRICT;
CREATE INDEX user_roles_role_idx ON user_roles(role, user_id);

CREATE TABLE account_policies (
    user_id INTEGER NOT NULL PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    can_edit_identity INTEGER NOT NULL DEFAULT 1 CHECK (can_edit_identity IN (0, 1)),
    can_bind_external INTEGER NOT NULL DEFAULT 1 CHECK (can_bind_external IN (0, 1)),
    can_close_account INTEGER NOT NULL DEFAULT 1 CHECK (can_close_account IN (0, 1)),
    can_export_data INTEGER NOT NULL DEFAULT 1 CHECK (can_export_data IN (0, 1)),
    client_mode TEXT NOT NULL DEFAULT 'all' CHECK (client_mode IN ('all', 'allowlist')),
    require_mfa INTEGER NOT NULL DEFAULT 0 CHECK (require_mfa IN (0, 1)),
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE account_allowed_clients (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id)
) STRICT;
CREATE INDEX account_allowed_clients_client_idx ON account_allowed_clients(client_id);

CREATE TABLE email_challenges (
    challenge_hash BLOB NOT NULL PRIMARY KEY CHECK (length(challenge_hash) = 32),
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'bind')),
    address TEXT NOT NULL,
    address_key TEXT NOT NULL COLLATE BINARY,
    code_mac BLOB NOT NULL CHECK (length(code_mac) = 32),
    placeholder INTEGER NOT NULL DEFAULT 0 CHECK (placeholder IN (0, 1)),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    consumed_at INTEGER,
    CHECK (purpose = 'register' OR placeholder = 0)
) STRICT;
CREATE INDEX email_challenges_exp_idx ON email_challenges(expires_at);
CREATE INDEX email_challenges_address_idx ON email_challenges(address_key, issued_at);

CREATE TABLE security_budgets (
    bucket TEXT NOT NULL,
    key_digest BLOB NOT NULL CHECK (length(key_digest) = 32),
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL CHECK (window_end > window_start),
    count INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (bucket, key_digest, window_start)
) STRICT;
CREATE INDEX security_budgets_exp_idx ON security_budgets(window_end);

CREATE TABLE bootstrap_tokens (
    token_hash BLOB NOT NULL PRIMARY KEY CHECK (length(token_hash) = 32),
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    consumed_at INTEGER
) STRICT;
CREATE INDEX bootstrap_tokens_user_idx ON bootstrap_tokens(user_id);
