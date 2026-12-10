ALTER TABLE users ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0
    CHECK (is_demo IN (0, 1) AND (is_demo = 0 OR is_admin = 0));

-- 演示账号的凭据只在运维显式切回普通类型后才能变更。
CREATE TRIGGER demo_account_fixed_credentials
BEFORE UPDATE OF username, password_hash ON users
WHEN OLD.is_demo = 1 AND (NEW.username <> OLD.username OR NEW.password_hash <> OLD.password_hash)
BEGIN
    SELECT RAISE(ABORT, 'demo account credentials are locked');
END;
