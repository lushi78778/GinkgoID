-- 上一次启用的 OP 规则版本，用于启动前完成版本变更处置。
CREATE TABLE privacy_policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_version TEXT NOT NULL
) STRICT;

-- 保存本地账户及其停用状态、服务协议确认版本与不可变公开 subject。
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
    created_at INTEGER NOT NULL
) STRICT;

-- 在有限冷却期内保留注销用户名的带密钥指纹，避免被重新注册冒充。
CREATE TABLE reserved_usernames (
    key_version TEXT NOT NULL,
    username_mac BLOB NOT NULL CHECK (length(username_mac) = 32),
    reserved_until INTEGER NOT NULL,
    PRIMARY KEY (key_version, username_mac)
) STRICT;
CREATE INDEX reserved_usernames_exp_idx ON reserved_usernames(reserved_until);

-- 保存管理员登记的 RP、当前客户端 secret 摘要、处理者角色及授权页展示所需的告知元数据。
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
    disabled_at INTEGER
) STRICT;

-- 标识同一浏览器配置中的历次登录，并用代数区分登出前后的表单。
CREATE TABLE browsers (
    id INTEGER PRIMARY KEY,
    cookie_hash BLOB NOT NULL UNIQUE CHECK (length(cookie_hash) = 32),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX browsers_exp_idx ON browsers(expires_at);

-- 保存浏览器会话、认证时间和最近一次管理员密码确认的时间。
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

-- 保存短期授权交互，请求以独立的流程 Cookie 和一次性句柄共同绑定。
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

-- 保存可复用的在线同意，以及撤回后作废旧表单所需的修订号。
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

-- 最少同意证据。与业务停用、注销和在线同意缓存的期限分开管理。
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

-- 保存一次性授权码的绑定快照，耗用后作为派生令牌的授权记录。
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

-- 保存 UserInfo 凭据的摘要、实际 scope 和撤销状态。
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

-- 同一 code_id 标识一次授权；分别记录轮换与主动撤销。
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

-- 保存 SQLite 固定窗口限流计数，key 包含操作类别和规范化来源，按窗口结束时间计算保留期。
CREATE TABLE rate_limits (
    key TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL CHECK (window_end > window_start),
    count INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (key, window_start)
) STRICT;
CREATE INDEX rate_window_idx ON rate_limits(window_end);
