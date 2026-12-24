-- GinkgoID 数据库迁移 · MySQL 8.4 使用 InnoDB。DDL 可能隐式提交，中断后先核对迁移状态及实际表结构。
-- 空库使用 init，已有库使用 migrate plan 和 migrate apply。请勿直接导入整个文件。
-- 每个 migration 标题后的正文直到下一标题或文件末尾参与校验，包含注释和换行。
-- 新版本仅在末尾追加，两种引擎使用相同的编号和名称。
-- migration 0001_baseline | 站点实例、账号、客户端及迁移基线
-- GinkgoID 2.0 MySQL 8 基线（版本 1），与 SQLite 基线逻辑等价。
-- 时间统一为 UTC Unix 秒 BIGINT；随机主体与摘要使用 BINARY；唯一业务键使用 VARBINARY 避免排序规则等价。

CREATE TABLE instance_meta (
    id TINYINT NOT NULL PRIMARY KEY,
    instance_id BINARY(16) NOT NULL,
    issuer VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    CONSTRAINT instance_meta_single_row CHECK (id = 1),
    CONSTRAINT instance_meta_id_len CHECK (LENGTH(instance_id) = 16)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE users (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    subject BINARY(16) NOT NULL,
    username VARCHAR(64) NOT NULL,
    username_key VARBINARY(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    security_version BIGINT NOT NULL DEFAULT 0,
    policy_version BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    CONSTRAINT users_subject_uq UNIQUE (subject),
    CONSTRAINT users_username_key_uq UNIQUE (username_key),
    CONSTRAINT users_status_chk CHECK (status IN ('pending', 'active', 'disabled', 'closing', 'deleted')),
    CONSTRAINT users_security_version_chk CHECK (security_version >= 0),
    CONSTRAINT users_policy_version_chk CHECK (policy_version >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE user_emails (
    user_id BIGINT NOT NULL PRIMARY KEY,
    binding_id BINARY(16) NOT NULL,
    address VARCHAR(320) NOT NULL,
    address_key VARBINARY(320) NOT NULL,
    verified_at BIGINT NOT NULL,
    CONSTRAINT user_emails_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_emails_binding_uq UNIQUE (binding_id),
    CONSTRAINT user_emails_address_key_uq UNIQUE (address_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE clients (
    client_id VARCHAR(64) NOT NULL PRIMARY KEY,
    secret_digest BINARY(32) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    created_at BIGINT NOT NULL,
    CONSTRAINT clients_status_chk CHECK (status IN ('active', 'paused', 'deleted')),
    CONSTRAINT clients_secret_len_chk CHECK (LENGTH(secret_digest) = 32)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE authorization_codes (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    digest BINARY(32) NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    user_id BIGINT NOT NULL,
    redirect_uri VARCHAR(2048) NOT NULL,
    scope VARCHAR(255) NOT NULL,
    pkce_challenge CHAR(43) NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT NULL,
    invalidated_at BIGINT NULL,
    CONSTRAINT codes_digest_uq UNIQUE (digest),
    CONSTRAINT codes_client_fk FOREIGN KEY (client_id) REFERENCES clients(client_id),
    CONSTRAINT codes_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT codes_pkce_len_chk CHECK (LENGTH(pkce_challenge) = 43),
    CONSTRAINT codes_expiry_chk CHECK (expires_at > created_at),
    CONSTRAINT codes_terminal_chk CHECK (used_at IS NULL OR invalidated_at IS NULL),
    INDEX codes_client_idx (client_id),
    INDEX codes_user_idx (user_id),
    INDEX codes_exp_idx (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- migration 0002_identity_core | 密码与角色、账号策略、邮箱验证和限流预算
-- GinkgoID 2.0 MySQL 8 迁移 0002：身份核心，与 SQLite 0002 逻辑等价。

CREATE TABLE user_passwords (
    user_id BIGINT NOT NULL PRIMARY KEY,
    encoded_hash VARBINARY(255) NOT NULL,
    changed_at BIGINT NOT NULL,
    CONSTRAINT user_passwords_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_passwords_hash_len_chk CHECK (LENGTH(encoded_hash) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE user_roles (
    user_id BIGINT NOT NULL,
    role VARCHAR(32) NOT NULL,
    granted_at BIGINT NOT NULL,
    granted_by BIGINT NULL,
    PRIMARY KEY (user_id, role),
    CONSTRAINT user_roles_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_roles_granted_by_fk FOREIGN KEY (granted_by) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT user_roles_role_chk CHECK (role IN ('admin')),
    INDEX user_roles_role_idx (role, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE account_policies (
    user_id BIGINT NOT NULL PRIMARY KEY,
    can_edit_identity TINYINT NOT NULL DEFAULT 1,
    can_bind_external TINYINT NOT NULL DEFAULT 1,
    can_close_account TINYINT NOT NULL DEFAULT 1,
    can_export_data TINYINT NOT NULL DEFAULT 1,
    client_mode VARCHAR(16) NOT NULL DEFAULT 'all',
    require_mfa TINYINT NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL,
    CONSTRAINT account_policies_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT account_policies_edit_chk CHECK (can_edit_identity IN (0, 1)),
    CONSTRAINT account_policies_bind_chk CHECK (can_bind_external IN (0, 1)),
    CONSTRAINT account_policies_close_chk CHECK (can_close_account IN (0, 1)),
    CONSTRAINT account_policies_export_chk CHECK (can_export_data IN (0, 1)),
    CONSTRAINT account_policies_client_mode_chk CHECK (client_mode IN ('all', 'allowlist')),
    CONSTRAINT account_policies_mfa_chk CHECK (require_mfa IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE account_allowed_clients (
    user_id BIGINT NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, client_id),
    CONSTRAINT account_allowed_clients_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT account_allowed_clients_client_fk FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE,
    INDEX account_allowed_clients_client_idx (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE email_challenges (
    challenge_hash BINARY(32) NOT NULL PRIMARY KEY,
    purpose VARCHAR(16) NOT NULL,
    address VARCHAR(320) NOT NULL,
    address_key VARBINARY(320) NOT NULL,
    code_mac BINARY(32) NOT NULL,
    placeholder TINYINT NOT NULL DEFAULT 0,
    failed_attempts INT NOT NULL DEFAULT 0,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT NULL,
    CONSTRAINT email_challenges_purpose_chk CHECK (purpose IN ('register', 'bind')),
    CONSTRAINT email_challenges_placeholder_chk CHECK (placeholder IN (0, 1)),
    CONSTRAINT email_challenges_attempts_chk CHECK (failed_attempts BETWEEN 0 AND 5),
    CONSTRAINT email_challenges_expiry_chk CHECK (expires_at > issued_at),
    CONSTRAINT email_challenges_placeholder_purpose_chk CHECK (purpose = 'register' OR placeholder = 0),
    INDEX email_challenges_exp_idx (expires_at),
    INDEX email_challenges_address_idx (address_key, issued_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE security_budgets (
    bucket VARCHAR(64) NOT NULL,
    key_digest BINARY(32) NOT NULL,
    window_start BIGINT NOT NULL,
    window_end BIGINT NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (bucket, key_digest, window_start),
    CONSTRAINT security_budgets_count_chk CHECK (count > 0),
    CONSTRAINT security_budgets_window_chk CHECK (window_end > window_start),
    INDEX security_budgets_exp_idx (window_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE bootstrap_tokens (
    token_hash BINARY(32) NOT NULL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT NULL,
    CONSTRAINT bootstrap_tokens_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT bootstrap_tokens_expiry_chk CHECK (expires_at > created_at),
    INDEX bootstrap_tokens_user_idx (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- migration 0003_login_credentials | 登录凭据与浏览器会话，区分首验和正式会话
-- 密码首验和正式会话共用撤销机制。用途参与查询，首验不能直接访问业务资源。
CREATE TABLE login_credentials (
 token_hash BINARY(32) NOT NULL PRIMARY KEY,
 browser_hash BINARY(32) NOT NULL,
 user_id BIGINT NOT NULL,
 security_version BIGINT NOT NULL,
 purpose VARCHAR(16) NOT NULL CHECK (purpose IN ('first','session')),
 issued_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL, CHECK (expires_at > issued_at),
 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX login_browser_idx ON login_credentials(browser_hash);
CREATE INDEX login_expiry_idx ON login_credentials(expires_at);
CREATE INDEX login_user_idx ON login_credentials(user_id);
-- migration 0004_mfa | 动态验证码、恢复码与恢复状态
-- 只有完成双重确认后才写入正式因素。恢复期间保留占位，禁止退回仅密码登录。
CREATE TABLE login_totp (
    user_id BIGINT NOT NULL PRIMARY KEY,
    sealed_secret VARBINARY(96) NOT NULL,
    last_step BIGINT NOT NULL,
    failures BIGINT NOT NULL,
    retry_at BIGINT NOT NULL,
    recovery_hash BINARY(32) NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE login_recovery_codes (
    user_id BIGINT NOT NULL,
    code_hash BINARY(32) NOT NULL,
    PRIMARY KEY (user_id, code_hash),
    FOREIGN KEY (user_id) REFERENCES login_totp(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;
-- migration 0005_passkeys | 通行密钥登记与一次性挑战
-- 凭据按原始 ID 的 SHA-256 全站唯一，完整公钥与计数器保存在凭据数据中。
CREATE TABLE login_passkeys (
    key_hash BINARY(32) NOT NULL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    credential BLOB NOT NULL,
    created_at BIGINT NOT NULL,
    frozen_at BIGINT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX login_passkeys_user_idx ON login_passkeys(user_id);

-- 每个浏览器、用途和登记会话只保留一个进行中的挑战。
CREATE TABLE passkey_challenges (
    scope_hash BINARY(32) NOT NULL PRIMARY KEY,
    challenge_hash BINARY(32) NOT NULL,
    session_data BLOB NOT NULL,
    expires_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE INDEX passkey_expiry_idx ON passkey_challenges(expires_at);
-- migration 0006_external | 第三方身份绑定、授权流程与强认证时间
-- 旧会话无法证明是否完成强认证，按普通密码会话处理。
ALTER TABLE login_credentials ADD COLUMN auth_method VARCHAR(16) NOT NULL DEFAULT 'password';

CREATE TABLE external_links (
    provider VARCHAR(16) NOT NULL,
    upstream_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    bound_at BIGINT NOT NULL,
    PRIMARY KEY (provider, upstream_id),
    UNIQUE (user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 同一浏览器的同平台同意图只允许一个进行中的流程。上游令牌不落库。
CREATE TABLE external_flows (
    scope_hash BINARY(32) NOT NULL PRIMARY KEY,
    browser_hash BINARY(32) NOT NULL,
    handle_hash BINARY(32) NOT NULL,
    stage VARCHAR(16) NOT NULL,
    user_id BIGINT NOT NULL,
    security_version BIGINT NOT NULL,
    upstream_id BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE INDEX external_expiry_idx ON external_flows(expires_at);
CREATE INDEX external_browser_idx ON external_flows(browser_hash);
-- migration 0007_external_signup | 第三方注册验证与邮件挑战轮换
-- 新验证码送达后才切换引用。并发发送按上一版序号条件更新。
ALTER TABLE external_flows ADD COLUMN email_hash BINARY(32) NULL;
ALTER TABLE external_flows ADD COLUMN mail_revision BIGINT NOT NULL DEFAULT 0;

CREATE TABLE signup_agreements (
    user_id BIGINT NOT NULL PRIMARY KEY,
    terms_version VARCHAR(64) NOT NULL,
    privacy_version VARCHAR(64) NOT NULL,
    accepted_at BIGINT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 安全通知仅引用邮箱绑定，换绑后不向新邮箱投递旧绑定的事件。
CREATE TABLE unlink_notices (
    event_id BINARY(32) NOT NULL PRIMARY KEY,
    binding_id BINARY(16) NOT NULL,
    provider VARCHAR(16) NOT NULL,
    available_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES user_emails(binding_id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX unlink_due_idx ON unlink_notices(available_at,event_id);
-- migration 0008_admin_recovery | 管理员恢复审批和票据使用记录
-- 每次批准独立留痕。补发、使用和最终完成分开记录，不保存原始票据及恢复码。
CREATE TABLE admin_recoveries (
    permit_hash BINARY(32) NOT NULL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    security_version BIGINT NOT NULL,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    cancelled_at BIGINT NULL,
    verified_at BIGINT NULL,
    proof_hash BINARY(32) NULL,
    completed_at BIGINT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;
CREATE INDEX admin_recovery_user_idx ON admin_recoveries(user_id,completed_at,cancelled_at);
-- migration 0009_security_notices | 账号安全通知，独立保存短期投递快照
-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE security_notices (
    event_id BINARY(32) NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind VARCHAR(24) NOT NULL CHECK(kind IN ('recovery','email_change')),
    address VARCHAR(320) NOT NULL,
    available_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
-- migration 0010_admin_transfers | 管理员交接与幂等回执
-- 操作编号与请求凭据仅保存摘要，交接与回执同一事务提交。
CREATE TABLE admin_transfers (
    action_hash BINARY(32) NOT NULL PRIMARY KEY,
    request_hash BINARY(32) NOT NULL,
    source_subject BINARY(16) NOT NULL,
    target_subject BINARY(16) NOT NULL,
    completed_at BIGINT NOT NULL,
    CHECK(source_subject <> target_subject)
) ENGINE=InnoDB;
-- migration 0011_oidc | OIDC 客户端参数、授权族及令牌生命周期
-- 只有明确登记协议参数的客户端才可进入授权流程。
CREATE TABLE op_clients (
 client_id VARCHAR(64) NOT NULL PRIMARY KEY,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 introspection BIGINT NOT NULL CHECK(introspection IN (0,1)),
 offline BIGINT NOT NULL CHECK(offline IN (0,1)),
 FOREIGN KEY(client_id) REFERENCES clients(client_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 一次明确同意对应一个独立授权族。保留已用码摘要直到整个族到期。
CREATE TABLE op_grants (
 grant_hash BINARY(32) NOT NULL PRIMARY KEY,
 client_id VARCHAR(64) NOT NULL,
 user_id BIGINT NOT NULL,
 security_version BIGINT NOT NULL,
 browser_hash BINARY(32) NOT NULL,
 session_hash BINARY(32) NOT NULL,
 redirect_uri TEXT NOT NULL,
 scope TEXT NOT NULL,
 nonce TEXT NOT NULL,
 rp_state TEXT NOT NULL,
 challenge VARCHAR(43) NOT NULL,
 auth_time BIGINT NOT NULL,
 phase VARCHAR(12) NOT NULL CHECK(phase IN ('pending','denied','code','issued','revoked')),
 code_hash BINARY(32) NULL UNIQUE,
 consent_at BIGINT NULL,
 expires_at BIGINT NOT NULL,
 FOREIGN KEY(client_id) REFERENCES op_clients(client_id) ON DELETE CASCADE,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE INDEX op_owner_idx ON op_grants(user_id,client_id);
CREATE INDEX op_browser_idx ON op_grants(browser_hash);
CREATE INDEX op_expiry_idx ON op_grants(expires_at);

CREATE TABLE op_tokens (
 token_hash BINARY(32) NOT NULL PRIMARY KEY,
 grant_hash BINARY(32) NOT NULL,
 kind VARCHAR(8) NOT NULL CHECK(kind IN ('access','refresh')),
 expires_at BIGINT NOT NULL,
 used_at BIGINT NULL,
 FOREIGN KEY(grant_hash) REFERENCES op_grants(grant_hash) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX op_family_idx ON op_tokens(grant_hash);
-- migration 0012_portal | 开发者申请、域名证明与审批状态
CREATE TABLE portal_apps (
 app_id VARCHAR(32) NOT NULL PRIMARY KEY,
 owner_id BIGINT NOT NULL,
 revision BIGINT NOT NULL,
 title VARCHAR(100) NOT NULL,
 domain VARCHAR(253) NOT NULL,
 reserved_domain VARCHAR(253) NULL UNIQUE,
 privacy_uri TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 offline BIGINT NOT NULL,
 introspect BIGINT NOT NULL,
 stage VARCHAR(20) NOT NULL,
 proof VARCHAR(64) NOT NULL,
 deadline BIGINT NOT NULL,
 reason VARCHAR(500) NOT NULL,
 FOREIGN KEY(owner_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE INDEX portal_owner_idx ON portal_apps(owner_id,app_id);
CREATE INDEX portal_stage_idx ON portal_apps(stage,app_id);
CREATE TABLE management_events (
 event_id BINARY(32) NOT NULL PRIMARY KEY,
 actor_id BIGINT NOT NULL,
 target VARCHAR(64) NOT NULL,
 operation VARCHAR(32) NOT NULL,
 reason VARCHAR(500) NOT NULL,
 happened_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE INDEX management_events_idx ON management_events(target,happened_at);
-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE notice_upgrade (
    event_id BINARY(32) NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind VARCHAR(24) NOT NULL CHECK(kind IN ('recovery','email_change','role')),
    address VARCHAR(320) NOT NULL,
    available_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB;
INSERT INTO notice_upgrade SELECT * FROM security_notices;
DROP TABLE security_notices;
ALTER TABLE notice_upgrade RENAME TO security_notices;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
-- migration 0013_governance | 账号注销、个人资料导出与处置记录
-- 处置与投递分开保存，审计不保存票据明文及邮件地址。
CREATE TABLE closures (
 user_id BIGINT NOT NULL PRIMARY KEY,
 ticket BINARY(32) NOT NULL UNIQUE,
 started BIGINT NOT NULL,
 due_at BIGINT NOT NULL,
 rule VARCHAR(128) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE privacy_events (
 event_id BINARY(32) NOT NULL PRIMARY KEY,
 user_id BIGINT NOT NULL,
 kind VARCHAR(128) NOT NULL,
 outcome VARCHAR(128) NOT NULL,
 created_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE TABLE privacy_outbox (
 event_id BINARY(32) NOT NULL PRIMARY KEY,
 user_id BIGINT NOT NULL,
 kind VARCHAR(128) NOT NULL,
 available_at BIGINT NOT NULL,
 attempts BIGINT NOT NULL,
 expires_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE TABLE offline_guards (
 purpose VARCHAR(128) NOT NULL PRIMARY KEY,
 detail VARCHAR(128) NOT NULL
) ENGINE=InnoDB;
CREATE INDEX closure_due_idx ON closures(due_at,user_id);
CREATE INDEX privacy_due_idx ON privacy_outbox(available_at,event_id);
CREATE INDEX privacy_owner_idx ON privacy_events(user_id,created_at);
CREATE INDEX privacy_result_idx ON privacy_events(outcome,created_at);
CREATE INDEX privacy_exp_idx ON privacy_outbox(expires_at,event_id);
-- migration 0014_online_consents | 在线同意复用，独立于单次授权族
-- 可复用的在线同意独立于一次性授权。无历史同意迁入。
CREATE TABLE op_consents (
 consent_key BINARY(32) NOT NULL PRIMARY KEY,
 user_id BIGINT NOT NULL,
 client_id VARCHAR(64) NOT NULL,
 session_key BINARY(32) NOT NULL,
 scope VARCHAR(64) NOT NULL,
 policy_version VARCHAR(128) NOT NULL,
 notice_digest BINARY(32) NOT NULL,
 security_version BIGINT NOT NULL,
 accepted_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL,
 INDEX op_consent_user_idx(user_id,client_id),
 INDEX op_consent_client_idx(client_id),
 INDEX op_consent_session_idx(session_key),
 INDEX op_consent_expiry_idx(expires_at,consent_key),
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
 FOREIGN KEY(client_id) REFERENCES op_clients(client_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- migration 0015_site_owned_apps | 站点自有应用，管理权随站点角色交接
-- 站点自有 RP 的管理权限属于站点。portal_apps.owner_id 仅保留登记人。
CREATE TABLE site_owned_apps (
 app_id VARCHAR(32) NOT NULL PRIMARY KEY,
 FOREIGN KEY(app_id) REFERENCES portal_apps(app_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- 2.0.3 的离线登记与审计在同一事务。仅按该证据迁入，普通管理员申请不自动变为站点所有。
INSERT INTO site_owned_apps(app_id)
SELECT DISTINCT p.app_id FROM portal_apps p
JOIN management_events e ON e.target=p.app_id AND e.operation='site_submit';
-- migration 0016_authorization_revision | 授权修订，旧授权缺少修订证明时重新确认
-- 旧授权没有修订证据，需要重新确认。到期记录由正常清理任务回收。
ALTER TABLE instance_meta ADD COLUMN authorization_revision BIGINT NOT NULL DEFAULT 1 CHECK(authorization_revision > 0);
ALTER TABLE op_clients ADD COLUMN notice_revision BIGINT NOT NULL DEFAULT 1 CHECK(notice_revision > 0);
ALTER TABLE op_grants
 ADD COLUMN authorization_revision BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN notice_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE op_consents
 ADD COLUMN authorization_revision BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN notice_revision BIGINT NOT NULL DEFAULT 0;
UPDATE op_grants SET expires_at=0 WHERE authorization_revision=0 AND phase IN ('code','issued','revoked');
UPDATE op_consents SET expires_at=0 WHERE authorization_revision=0;
-- migration 0017_historical_recovery | 恢复后的历史身份复核与凭据重建
-- 历史身份复核与凭据重建，恢复快照时不导入任何批准或完成状态。
CREATE TABLE historical_recoveries (
 user_id BIGINT NOT NULL PRIMARY KEY,
 security_version BIGINT NOT NULL,
 approved_by BIGINT NOT NULL,
 approved_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL,
 completed_at BIGINT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
-- migration 0018_external_subject | 支持上游字符串账号标识
ALTER TABLE external_links MODIFY COLUMN upstream_id VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
ALTER TABLE external_flows MODIFY COLUMN upstream_id VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
-- migration 0019_rp_email | 按应用审批邮箱共享范围
ALTER TABLE op_clients ADD COLUMN email_recipient VARCHAR(100) NOT NULL DEFAULT '';
ALTER TABLE op_clients ADD COLUMN email_contact VARCHAR(254) NOT NULL DEFAULT '';
ALTER TABLE op_clients ADD COLUMN email_purpose VARCHAR(500) NOT NULL DEFAULT '';
