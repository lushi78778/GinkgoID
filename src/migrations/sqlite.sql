-- GinkgoID 数据库迁移 · SQLite 由迁移器控制写事务。维护前停写并备份，跨结构回退须恢复匹配的数据库快照。
-- 空库使用 init，已有库使用 migrate plan 和 migrate apply。请勿直接导入整个文件。
-- 每个 migration 标题后的正文直到下一标题或文件末尾参与校验，包含注释和换行。
-- 新版本仅在末尾追加，两种引擎使用相同的编号和名称。
-- migration 0001_baseline | 站点实例、账号、客户端及迁移基线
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
-- migration 0002_identity_core | 密码与角色、账号策略、邮箱验证和限流预算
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
-- migration 0003_login_credentials | 登录凭据与浏览器会话，区分首验和正式会话
-- 密码首验和正式会话共用撤销机制。用途参与查询，首验不能直接访问业务资源。
CREATE TABLE login_credentials (
 token_hash BLOB NOT NULL PRIMARY KEY,
 browser_hash BLOB NOT NULL,
 user_id INTEGER NOT NULL,
 security_version INTEGER NOT NULL,
 purpose TEXT NOT NULL CHECK (purpose IN ('first','session')),
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX login_browser_idx ON login_credentials(browser_hash);
CREATE INDEX login_expiry_idx ON login_credentials(expires_at);
CREATE INDEX login_user_idx ON login_credentials(user_id);
-- migration 0004_mfa | 动态验证码、恢复码与恢复状态
-- 只有完成双重确认后才写入正式因素。恢复期间保留占位，禁止退回仅密码登录。
CREATE TABLE login_totp (
    user_id INTEGER NOT NULL PRIMARY KEY,
    sealed_secret BLOB NOT NULL,
    last_step INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    retry_at INTEGER NOT NULL,
    recovery_hash BLOB NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;

CREATE TABLE login_recovery_codes (
    user_id INTEGER NOT NULL,
    code_hash BLOB NOT NULL,
    PRIMARY KEY (user_id, code_hash),
    FOREIGN KEY (user_id) REFERENCES login_totp(user_id) ON DELETE CASCADE
) STRICT;
-- migration 0005_passkeys | 通行密钥登记与一次性挑战
-- 凭据按原始 ID 的 SHA-256 全站唯一，完整公钥与计数器保存在凭据数据中。
CREATE TABLE login_passkeys (
    key_hash BLOB NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    credential BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    frozen_at INTEGER NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX login_passkeys_user_idx ON login_passkeys(user_id);

-- 每个浏览器、用途和登记会话只保留一个进行中的挑战。
CREATE TABLE passkey_challenges (
    scope_hash BLOB NOT NULL PRIMARY KEY,
    challenge_hash BLOB NOT NULL,
    session_data BLOB NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX passkey_expiry_idx ON passkey_challenges(expires_at);
-- migration 0006_external | 第三方身份绑定、授权流程与强认证时间
-- 旧会话无法证明是否完成强认证，按普通密码会话处理。
ALTER TABLE login_credentials ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password';

CREATE TABLE external_links (
    provider TEXT NOT NULL,
    upstream_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    bound_at INTEGER NOT NULL,
    PRIMARY KEY (provider, upstream_id),
    UNIQUE (user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;

-- 同一浏览器的同平台同意图只允许一个进行中的流程。上游令牌不落库。
CREATE TABLE external_flows (
    scope_hash BLOB NOT NULL PRIMARY KEY,
    browser_hash BLOB NOT NULL,
    handle_hash BLOB NOT NULL,
    stage TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    security_version INTEGER NOT NULL,
    upstream_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX external_expiry_idx ON external_flows(expires_at);
CREATE INDEX external_browser_idx ON external_flows(browser_hash);
-- migration 0007_external_signup | 第三方注册验证与邮件挑战轮换
-- 新验证码送达后才切换引用。并发发送按上一版序号条件更新。
ALTER TABLE external_flows ADD COLUMN email_hash BLOB NULL;
ALTER TABLE external_flows ADD COLUMN mail_revision INTEGER NOT NULL DEFAULT 0;

CREATE TABLE signup_agreements (
    user_id INTEGER NOT NULL PRIMARY KEY,
    terms_version TEXT NOT NULL,
    privacy_version TEXT NOT NULL,
    accepted_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;

-- 安全通知仅引用邮箱绑定，换绑后不向新邮箱投递旧绑定的事件。
CREATE TABLE unlink_notices (
    event_id BLOB NOT NULL PRIMARY KEY,
    binding_id BLOB NOT NULL,
    provider TEXT NOT NULL,
    available_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES user_emails(binding_id) ON DELETE CASCADE
) STRICT;
CREATE INDEX unlink_due_idx ON unlink_notices(available_at,event_id);
-- migration 0008_admin_recovery | 管理员恢复审批和票据使用记录
-- 每次批准独立留痕。补发、使用和最终完成分开记录，不保存原始票据及恢复码。
CREATE TABLE admin_recoveries (
    permit_hash BLOB NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    security_version INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    cancelled_at INTEGER NULL,
    verified_at INTEGER NULL,
    proof_hash BLOB NULL,
    completed_at INTEGER NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
) STRICT;
CREATE INDEX admin_recovery_user_idx ON admin_recoveries(user_id,completed_at,cancelled_at);
-- migration 0009_security_notices | 账号安全通知，独立保存短期投递快照
-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE security_notices (
    event_id BLOB NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind TEXT NOT NULL CHECK(kind IN ('recovery','email_change')),
    address TEXT NOT NULL,
    available_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
-- migration 0010_admin_transfers | 管理员交接与幂等回执
-- 操作编号与请求凭据仅保存摘要，交接与回执同一事务提交。
CREATE TABLE admin_transfers (
    action_hash BLOB NOT NULL PRIMARY KEY,
    request_hash BLOB NOT NULL,
    source_subject BLOB NOT NULL,
    target_subject BLOB NOT NULL,
    completed_at INTEGER NOT NULL,
    CHECK(source_subject <> target_subject)
) STRICT;
-- migration 0011_oidc | OIDC 客户端参数、授权族及令牌生命周期
-- 只有明确登记协议参数的客户端才可进入授权流程。
CREATE TABLE op_clients (
 client_id TEXT NOT NULL PRIMARY KEY,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 introspection INTEGER NOT NULL CHECK(introspection IN (0,1)),
 offline INTEGER NOT NULL CHECK(offline IN (0,1)),
 FOREIGN KEY(client_id) REFERENCES clients(client_id) ON DELETE CASCADE
) STRICT;

-- 一次明确同意对应一个独立授权族。保留已用码摘要直到整个族到期。
CREATE TABLE op_grants (
 grant_hash BLOB NOT NULL PRIMARY KEY,
 client_id TEXT NOT NULL,
 user_id INTEGER NOT NULL,
 security_version INTEGER NOT NULL,
 browser_hash BLOB NOT NULL,
 session_hash BLOB NOT NULL,
 redirect_uri TEXT NOT NULL,
 scope TEXT NOT NULL,
 nonce TEXT NOT NULL,
 rp_state TEXT NOT NULL,
 challenge TEXT NOT NULL,
 auth_time INTEGER NOT NULL,
 phase TEXT NOT NULL CHECK(phase IN ('pending','denied','code','issued','revoked')),
 code_hash BLOB NULL UNIQUE,
 consent_at INTEGER NULL,
 expires_at INTEGER NOT NULL,
 FOREIGN KEY(client_id) REFERENCES op_clients(client_id) ON DELETE CASCADE,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX op_owner_idx ON op_grants(user_id,client_id);
CREATE INDEX op_browser_idx ON op_grants(browser_hash);
CREATE INDEX op_expiry_idx ON op_grants(expires_at);

CREATE TABLE op_tokens (
 token_hash BLOB NOT NULL PRIMARY KEY,
 grant_hash BLOB NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('access','refresh')),
 expires_at INTEGER NOT NULL,
 used_at INTEGER NULL,
 FOREIGN KEY(grant_hash) REFERENCES op_grants(grant_hash) ON DELETE CASCADE
) STRICT;
CREATE INDEX op_family_idx ON op_tokens(grant_hash);
-- migration 0012_portal | 开发者申请、域名证明与审批状态
CREATE TABLE portal_apps (
 app_id TEXT NOT NULL PRIMARY KEY,
 owner_id INTEGER NOT NULL,
 revision INTEGER NOT NULL,
 title TEXT NOT NULL,
 domain TEXT NOT NULL,
 reserved_domain TEXT NULL UNIQUE,
 privacy_uri TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 offline INTEGER NOT NULL,
 introspect INTEGER NOT NULL,
 stage TEXT NOT NULL,
 proof TEXT NOT NULL,
 deadline INTEGER NOT NULL,
 reason TEXT NOT NULL,
 FOREIGN KEY(owner_id) REFERENCES users(id)
) STRICT;
CREATE INDEX portal_owner_idx ON portal_apps(owner_id,app_id);
CREATE INDEX portal_stage_idx ON portal_apps(stage,app_id);
CREATE TABLE management_events (
 event_id BLOB NOT NULL PRIMARY KEY,
 actor_id INTEGER NOT NULL,
 target TEXT NOT NULL,
 operation TEXT NOT NULL,
 reason TEXT NOT NULL,
 happened_at INTEGER NOT NULL
) STRICT;
CREATE INDEX management_events_idx ON management_events(target,happened_at);
-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE notice_upgrade (
    event_id BLOB NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind TEXT NOT NULL CHECK(kind IN ('recovery','email_change','role')),
    address TEXT NOT NULL,
    available_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO notice_upgrade SELECT * FROM security_notices;
DROP TABLE security_notices;
ALTER TABLE notice_upgrade RENAME TO security_notices;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
-- migration 0013_governance | 账号注销、个人资料导出与处置记录
-- 处置与投递分开保存，审计不保存票据明文及邮件地址。
CREATE TABLE closures (
 user_id INTEGER NOT NULL PRIMARY KEY,
 ticket BLOB NOT NULL UNIQUE,
 started INTEGER NOT NULL,
 due_at INTEGER NOT NULL,
 rule TEXT NOT NULL
) STRICT;
CREATE TABLE privacy_events (
 event_id BLOB NOT NULL PRIMARY KEY,
 user_id INTEGER NOT NULL,
 kind TEXT NOT NULL,
 outcome TEXT NOT NULL,
 created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE privacy_outbox (
 event_id BLOB NOT NULL PRIMARY KEY,
 user_id INTEGER NOT NULL,
 kind TEXT NOT NULL,
 available_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE offline_guards (
 purpose TEXT NOT NULL PRIMARY KEY,
 detail TEXT NOT NULL
) STRICT;
CREATE INDEX closure_due_idx ON closures(due_at,user_id);
CREATE INDEX privacy_due_idx ON privacy_outbox(available_at,event_id);
CREATE INDEX privacy_owner_idx ON privacy_events(user_id,created_at);
CREATE INDEX privacy_result_idx ON privacy_events(outcome,created_at);
CREATE INDEX privacy_exp_idx ON privacy_outbox(expires_at,event_id);
-- migration 0014_online_consents | 在线同意复用，独立于单次授权族
-- 可复用的在线同意独立于一次性授权。无历史同意迁入。
CREATE TABLE op_consents (
 consent_key BLOB NOT NULL PRIMARY KEY CHECK(length(consent_key)=32),
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES op_clients(client_id) ON DELETE CASCADE,
 session_key BLOB NOT NULL CHECK(length(session_key)=32),
 scope TEXT NOT NULL,
 policy_version TEXT NOT NULL,
 notice_digest BLOB NOT NULL CHECK(length(notice_digest)=32),
 security_version INTEGER NOT NULL,
 accepted_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX op_consent_user_idx ON op_consents(user_id,client_id);
CREATE INDEX op_consent_client_idx ON op_consents(client_id);
CREATE INDEX op_consent_session_idx ON op_consents(session_key);
CREATE INDEX op_consent_expiry_idx ON op_consents(expires_at,consent_key);
-- migration 0015_site_owned_apps | 站点自有应用，管理权随站点角色交接
-- 站点自有 RP 的管理权限属于站点。portal_apps.owner_id 仅保留登记人。
CREATE TABLE site_owned_apps (
 app_id TEXT NOT NULL PRIMARY KEY REFERENCES portal_apps(app_id) ON DELETE CASCADE
) STRICT;
-- 2.0.3 的离线登记与审计在同一事务。仅按该证据迁入，普通管理员申请不自动变为站点所有。
INSERT INTO site_owned_apps(app_id)
SELECT DISTINCT p.app_id FROM portal_apps p
JOIN management_events e ON e.target=p.app_id AND e.operation='site_submit';
-- migration 0016_authorization_revision | 授权修订，旧授权缺少修订证明时重新确认
-- 修订 0 仅表示历史记录。没有可核对的修订证据时，经升级重新授权。
ALTER TABLE instance_meta ADD COLUMN authorization_revision INTEGER NOT NULL DEFAULT 1 CHECK(authorization_revision > 0);
ALTER TABLE op_clients ADD COLUMN notice_revision INTEGER NOT NULL DEFAULT 1 CHECK(notice_revision > 0);
ALTER TABLE op_grants ADD COLUMN authorization_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE op_grants ADD COLUMN notice_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE op_consents ADD COLUMN authorization_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE op_consents ADD COLUMN notice_revision INTEGER NOT NULL DEFAULT 0;
UPDATE op_grants SET expires_at=0 WHERE authorization_revision=0 AND phase IN ('code','issued','revoked');
UPDATE op_consents SET expires_at=0 WHERE authorization_revision=0;
-- migration 0017_historical_recovery | 恢复后的历史身份复核与凭据重建
-- 历史身份复核与凭据重建，恢复快照时不导入任何批准或完成状态。
CREATE TABLE historical_recoveries (
 user_id INTEGER NOT NULL PRIMARY KEY,
 security_version INTEGER NOT NULL,
 approved_by INTEGER NOT NULL,
 approved_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 completed_at INTEGER,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
-- migration 0018_external_subject | 支持上游字符串账号标识
CREATE TABLE external_links_next (
    provider TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    bound_at INTEGER NOT NULL,
    PRIMARY KEY (provider, upstream_id),
    UNIQUE (user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
INSERT INTO external_links_next(provider, upstream_id, user_id, bound_at)
    SELECT provider, CAST(upstream_id AS TEXT), user_id, bound_at FROM external_links;
DROP TABLE external_links;
ALTER TABLE external_links_next RENAME TO external_links;

CREATE TABLE external_flows_next (
    scope_hash BLOB NOT NULL PRIMARY KEY,
    browser_hash BLOB NOT NULL,
    handle_hash BLOB NOT NULL,
    stage TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    security_version INTEGER NOT NULL,
    upstream_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    email_hash BLOB NULL,
    mail_revision INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO external_flows_next(scope_hash, browser_hash, handle_hash, stage, user_id, security_version, upstream_id, expires_at, email_hash, mail_revision)
    SELECT scope_hash, browser_hash, handle_hash, stage, user_id, security_version, CAST(upstream_id AS TEXT), expires_at, email_hash, mail_revision FROM external_flows;
DROP TABLE external_flows;
ALTER TABLE external_flows_next RENAME TO external_flows;
CREATE INDEX external_expiry_idx ON external_flows(expires_at);
CREATE INDEX external_browser_idx ON external_flows(browser_hash);
-- migration 0019_rp_email | 按应用审批邮箱共享范围
ALTER TABLE op_clients ADD COLUMN email_recipient TEXT NOT NULL DEFAULT '';
ALTER TABLE op_clients ADD COLUMN email_contact TEXT NOT NULL DEFAULT '';
ALTER TABLE op_clients ADD COLUMN email_purpose TEXT NOT NULL DEFAULT '';
