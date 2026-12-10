-- 011_security_hardening.sql
-- 为 TOTP 增补连续失败锁定计数，为通行密钥增补克隆冻结时间戳，并补齐高频查询与外键子表索引。
ALTER TABLE login_totp ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0);
ALTER TABLE login_passkeys ADD COLUMN cloned_at INTEGER;

CREATE INDEX sessions_user_idx ON sessions(user_id);
CREATE INDEX sessions_revoked_idx ON sessions(revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX email_challenges_user_idx ON email_challenges(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX auth_requests_client_idx ON authorization_requests(client_id);
CREATE INDEX consents_client_idx ON consents(client_id);
CREATE INDEX client_applications_reviewer_idx ON client_applications(reviewer_id) WHERE reviewer_id IS NOT NULL;
CREATE INDEX developer_profiles_reviewer_idx ON developer_profiles(reviewer_id) WHERE reviewer_id IS NOT NULL;
CREATE UNIQUE INDEX clients_verified_domain_idx ON clients(verified_domain) WHERE deleted_at IS NULL AND verified_domain <> '';
