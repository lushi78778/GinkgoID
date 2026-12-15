-- GinkgoID OP SQLite 1.2 迁移基线。空库执行本脚本后继续迁移至当前版本。

-- 账号、主体发号与登录活动

-- subject 是对 RP 签发的主体。历史保留字段不参与当前登录方式判断。
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    subject TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE COLLATE BINARY,
    password_hash BLOB NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    terms_version TEXT NOT NULL,
    terms_accepted_at INTEGER NOT NULL,
    totp_secret BLOB,
    totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    disabled_at INTEGER,
    created_at INTEGER NOT NULL,
    legacy_subject TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0, 1) AND (is_demo = 0 OR is_admin = 0))
) STRICT;

CREATE TABLE reserved_usernames (
    key_version TEXT NOT NULL,
    username_mac BLOB NOT NULL CHECK (length(username_mac) = 32),
    reserved_until INTEGER NOT NULL,
    PRIMARY KEY (key_version, username_mac)
) STRICT;
CREATE INDEX reserved_usernames_exp_idx ON reserved_usernames(reserved_until);

CREATE TABLE account_subject_sequence (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_issued INTEGER NOT NULL CHECK (last_issued >= 66000)
) STRICT;

-- 首个账号主体从 066001 分配。
INSERT INTO account_subject_sequence (id, last_issued) VALUES (1, 66000);

CREATE TABLE user_login_activity (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    latest_at INTEGER NOT NULL,
    latest_ip TEXT NOT NULL,
    previous_at INTEGER,
    previous_ip TEXT
) STRICT;

-- 客户端、接入申请与开发者审核

CREATE TABLE clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
    redirect_uris_json TEXT NOT NULL CHECK (
        CASE WHEN json_valid(redirect_uris_json)
            THEN json_type(redirect_uris_json) = 'array' AND json_array_length(redirect_uris_json) > 0
            ELSE 0 END
    ),
    purpose TEXT NOT NULL DEFAULT '',
    contact TEXT NOT NULL DEFAULT '',
    privacy_policy_url TEXT NOT NULL DEFAULT '',
    separate_handler INTEGER NOT NULL DEFAULT 0 CHECK (separate_handler IN (0, 1)),
    notice_version INTEGER NOT NULL DEFAULT 1 CHECK (notice_version >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    disabled_at INTEGER,
    authorized_scope TEXT NOT NULL DEFAULT ''
        CHECK (authorized_scope IN ('', 'openid', 'openid profile')),
    verified_domain TEXT NOT NULL DEFAULT '',
    deleted_at INTEGER,
    paused_by_admin INTEGER NOT NULL DEFAULT 0 CHECK (paused_by_admin IN (0, 1))
) STRICT;
CREATE UNIQUE INDEX clients_verified_domain_idx ON clients(verified_domain) WHERE deleted_at IS NULL AND verified_domain <> '';

CREATE TABLE client_email_policies (
    client_id TEXT PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    domains_json TEXT NOT NULL CHECK (
        CASE WHEN json_valid(domains_json)
            THEN json_type(domains_json) = 'array'
            ELSE 0 END
    )
) STRICT;

CREATE TABLE client_applications (
    id TEXT PRIMARY KEY NOT NULL,
    applicant_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    name TEXT NOT NULL,
    responsible_name TEXT NOT NULL,
    icp_record_number TEXT NOT NULL,
    psb_record_number TEXT NOT NULL,
    processing_address TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL CHECK (json_valid(redirect_uris_json)),
    purpose TEXT NOT NULL,
    contact TEXT NOT NULL,
    privacy_policy_url TEXT NOT NULL,
    separate_handler INTEGER NOT NULL CHECK (separate_handler IN (0, 1)),
    scope TEXT NOT NULL CHECK (scope IN ('openid', 'openid profile')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    dns_verified_at INTEGER,
    review_note TEXT NOT NULL DEFAULT '',
    reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at INTEGER,
    client_id TEXT UNIQUE REFERENCES clients(id),
    created_at INTEGER NOT NULL,
    submitted_at INTEGER CHECK (submitted_at IS NULL OR dns_verified_at IS NOT NULL),
    CHECK (client_id IS NULL OR status = 'approved'),
    CHECK (status = 'pending' OR dns_verified_at IS NOT NULL),
    CHECK ((status = 'pending') = (reviewed_at IS NULL))
) STRICT;
CREATE INDEX client_applications_applicant_idx ON client_applications(applicant_id, created_at);
CREATE INDEX client_applications_reviewer_idx ON client_applications(reviewer_id) WHERE reviewer_id IS NOT NULL;

CREATE TABLE developer_profiles (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('individual', 'organization')),
    name TEXT NOT NULL,
    contact_name TEXT NOT NULL,
    homepage TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
    review_note TEXT NOT NULL DEFAULT '',
    submitted_at INTEGER NOT NULL,
    reviewed_at INTEGER,
    reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    CHECK ((status = 'pending') = (reviewed_at IS NULL))
) STRICT;
CREATE INDEX developer_profiles_status_idx ON developer_profiles(status, submitted_at);
CREATE INDEX developer_profiles_reviewer_idx ON developer_profiles(reviewer_id) WHERE reviewer_id IS NOT NULL;

-- 浏览器、会话与邮箱验证

CREATE TABLE browsers (
    id INTEGER PRIMARY KEY,
    cookie_hash BLOB NOT NULL UNIQUE CHECK (length(cookie_hash) = 32),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX browsers_exp_idx ON browsers(expires_at);

CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    session_hash BLOB NOT NULL UNIQUE CHECK (length(session_hash) = 32),
    user_id INTEGER NOT NULL REFERENCES users(id),
    browser_id INTEGER NOT NULL REFERENCES browsers(id),
    setup_only INTEGER NOT NULL DEFAULT 0 CHECK (setup_only IN (0, 1)),
    auth_time INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > auth_time),
    admin_verified_at INTEGER CHECK (admin_verified_at >= auth_time),
    revoked_at INTEGER
) STRICT;
CREATE INDEX sessions_exp_idx ON sessions(expires_at);
CREATE INDEX sessions_browser_idx ON sessions(browser_id);
CREATE INDEX sessions_user_idx ON sessions(user_id);
CREATE INDEX sessions_revoked_idx ON sessions(revoked_at) WHERE revoked_at IS NOT NULL;

CREATE TABLE user_emails (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    binding_id BLOB NOT NULL UNIQUE CHECK (length(binding_id) = 16),
    address TEXT NOT NULL UNIQUE COLLATE BINARY,
    domain TEXT NOT NULL COLLATE BINARY,
    policy_version TEXT NOT NULL DEFAULT '',
    verified_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX user_emails_address_nocase_idx ON user_emails(address COLLATE NOCASE);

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
CREATE INDEX email_challenges_user_idx ON email_challenges(user_id) WHERE user_id IS NOT NULL;

-- 动态验证码、通行密钥与恢复方式

CREATE TABLE login_totp (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    key_version TEXT NOT NULL,
    secret BLOB NOT NULL,
    last_step INTEGER NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0)
) STRICT;

CREATE TABLE login_passkeys (
    id BLOB PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    cloned_at INTEGER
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
    expires_at INTEGER NOT NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX login_challenges_expiry_idx ON login_challenges(expires_at);
CREATE INDEX login_challenges_user_idx ON login_challenges (user_id) WHERE user_id IS NOT NULL;

-- 授权、同意与派生凭据

CREATE TABLE privacy_policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_version TEXT NOT NULL
) STRICT;

CREATE TABLE authorization_requests (
    id INTEGER PRIMARY KEY,
    tx_hash BLOB NOT NULL UNIQUE CHECK (length(tx_hash) = 32),
    browser_hash BLOB NOT NULL CHECK (length(browser_hash) = 32),
    browser_id INTEGER REFERENCES browsers(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT NOT NULL,
    nonce TEXT NOT NULL,
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
    notice_version INTEGER NOT NULL,
    policy_version TEXT NOT NULL,
    prompt TEXT NOT NULL,
    max_age INTEGER CHECK (max_age >= 0),
    reauth_session_id INTEGER REFERENCES sessions(id),
    expires_at INTEGER NOT NULL,
    finished_at INTEGER
) STRICT;
CREATE INDEX auth_requests_exp_idx ON authorization_requests(expires_at);
CREATE INDEX auth_requests_session_idx ON authorization_requests(reauth_session_id);
CREATE INDEX auth_requests_browser_idx ON authorization_requests(browser_id);
CREATE INDEX auth_requests_client_idx ON authorization_requests(client_id);

CREATE TABLE consents (
    user_id INTEGER NOT NULL REFERENCES users(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    scope TEXT NOT NULL,
    notice_version INTEGER NOT NULL,
    policy_version TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    granted_at INTEGER,
    CHECK ((scope = '' AND granted_at IS NULL) OR (scope <> '' AND granted_at IS NOT NULL)),
    PRIMARY KEY (user_id, client_id)
) STRICT;
CREATE INDEX consents_client_idx ON consents(client_id);

CREATE TABLE consent_events (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    key_version TEXT NOT NULL,
    subject_mac BLOB NOT NULL CHECK (length(subject_mac) = 32),
    event_type TEXT NOT NULL CHECK (event_type IN ('rp_online', 'rp_offline', 'rp_withdraw', 'email_bind', 'email_withdraw')),
    client_id TEXT,
    notice_version INTEGER,
    policy_version TEXT NOT NULL,
    notice_snapshot_json TEXT NOT NULL CHECK (json_valid(notice_snapshot_json)),
    request_id TEXT UNIQUE,
    retain_on_account_delete INTEGER NOT NULL DEFAULT 0 CHECK (retain_on_account_delete IN (0, 1)),
    occurred_at INTEGER NOT NULL,
    retain_until INTEGER NOT NULL CHECK (retain_until > occurred_at)
) STRICT;
CREATE INDEX consent_events_exp_idx ON consent_events(retain_until);
CREATE INDEX consent_events_subject_idx ON consent_events(key_version, subject_mac);

CREATE TABLE authorization_codes (
    id INTEGER PRIMARY KEY,
    code_hash BLOB NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    client_id TEXT NOT NULL REFERENCES clients(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    session_id INTEGER NOT NULL REFERENCES sessions(id),
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT NOT NULL,
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
    offline_consent_event_id BLOB CHECK (length(offline_consent_event_id) = 16),
    auth_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    used_at INTEGER,
    invalidated_at INTEGER,
    CHECK (used_at IS NULL OR invalidated_at IS NULL)
) STRICT;
CREATE INDEX codes_client_idx ON authorization_codes(client_id);
CREATE INDEX codes_user_idx ON authorization_codes(user_id);
CREATE INDEX codes_session_idx ON authorization_codes(session_id);
CREATE INDEX codes_exp_idx ON authorization_codes(expires_at);

CREATE TABLE access_tokens (
    token_hash BLOB NOT NULL PRIMARY KEY CHECK (length(token_hash) = 32),
    code_id INTEGER NOT NULL REFERENCES authorization_codes(id),
    scope TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    revoked_at INTEGER
) STRICT;
CREATE INDEX access_code_idx ON access_tokens(code_id);
CREATE INDEX access_exp_idx ON access_tokens(expires_at);

-- 每次授权最多有一条未轮换且未撤销的刷新令牌。
CREATE TABLE refresh_tokens (
    token_hash BLOB NOT NULL PRIMARY KEY CHECK (length(token_hash) = 32),
    code_id INTEGER NOT NULL REFERENCES authorization_codes(id),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    grant_expires_at INTEGER NOT NULL CHECK (grant_expires_at >= expires_at),
    rotated_at INTEGER,
    revoked_at INTEGER
) STRICT;
CREATE INDEX refresh_code_idx ON refresh_tokens(code_id);
CREATE INDEX refresh_grant_exp_idx ON refresh_tokens(grant_expires_at);
CREATE UNIQUE INDEX refresh_current_per_grant_idx ON refresh_tokens(code_id)
WHERE rotated_at IS NULL AND revoked_at IS NULL;

-- 应用限流与恢复验收

CREATE TABLE rate_limits (
    key TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL CHECK (window_end > window_start),
    count INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (key, window_start)
) STRICT;
CREATE INDEX rate_window_idx ON rate_limits(window_end);

-- 记录备份还原后的复核状态。程序启动时据此选择是否允许常规运行。
CREATE TABLE restore_review (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    restored_at INTEGER NOT NULL,
    reviewed_at INTEGER,
    review_id TEXT,
    CHECK ((reviewed_at IS NULL) = (review_id IS NULL))
) STRICT;
