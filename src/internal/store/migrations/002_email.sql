-- 002_email.sql 复用 001 的账户停用和授权码失效字段。
-- 保存当前已验证邮箱及绑定时确认的规则版本；既有用户无绑定，更换时保留原用户 subject。
CREATE TABLE user_emails (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    binding_id BLOB NOT NULL UNIQUE CHECK (length(binding_id) = 16),
    address TEXT NOT NULL UNIQUE COLLATE BINARY,
    domain TEXT NOT NULL COLLATE BINARY,
    policy_version TEXT NOT NULL DEFAULT '',
    verified_at INTEGER NOT NULL
) STRICT;

-- 保存邮箱挑战、隐私规则版本和尝试次数，浏览器与用途完成绑定后才能消费。
CREATE TABLE email_challenges (
    challenge_hash BLOB NOT NULL PRIMARY KEY CHECK (length(challenge_hash) = 32),
    browser_hash BLOB NOT NULL CHECK (length(browser_hash) = 32),
    address TEXT NOT NULL COLLATE BINARY,
    domain TEXT NOT NULL COLLATE BINARY,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'bind')),
    policy_version TEXT NOT NULL DEFAULT '',
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
    expected_binding_id BLOB CHECK (length(expected_binding_id) = 16),
    flow_tx_hash BLOB CHECK (length(flow_tx_hash) = 32),
    code_mac BLOB NOT NULL CHECK (length(code_mac) = 32),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    used_at INTEGER,
    CHECK (
      (purpose = 'register' AND user_id IS NULL AND session_id IS NULL AND expected_binding_id IS NULL)
      OR (purpose = 'bind' AND user_id IS NOT NULL AND session_id IS NOT NULL)
    )
) STRICT;
CREATE INDEX email_challenges_exp_idx ON email_challenges(expires_at);
CREATE INDEX email_challenges_session_idx ON email_challenges(session_id);
CREATE INDEX email_challenges_target_idx ON email_challenges(browser_hash, purpose, address);

-- 保存每个 RP 的附加邮箱域策略，空数组表示沿用全局策略。
CREATE TABLE client_email_policies (
    client_id TEXT PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    domains_json TEXT NOT NULL CHECK (
        CASE WHEN json_valid(domains_json)
            THEN json_type(domains_json) = 'array'
            ELSE 0 END
    )
) STRICT;
