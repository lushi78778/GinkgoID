CREATE TABLE login_totp (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    key_version TEXT NOT NULL,
    secret BLOB NOT NULL,
    last_step INTEGER NOT NULL
) STRICT;

CREATE TABLE login_passkeys (
    id BLOB PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX login_passkeys_user_idx ON login_passkeys(user_id);

CREATE TABLE login_recovery_codes (
    code_hash BLOB PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX login_recovery_codes_user_idx ON login_recovery_codes(user_id);

CREATE TABLE login_challenges (
    id_hash BLOB PRIMARY KEY NOT NULL,
    scope_hash BLOB NOT NULL,
    purpose TEXT NOT NULL,
    payload BLOB NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX login_challenges_expiry_idx ON login_challenges(expires_at);
