-- 修订 0 仅表示历史记录。没有可核对的修订证据时，经升级重新授权。
ALTER TABLE instance_meta ADD COLUMN authorization_revision INTEGER NOT NULL DEFAULT 1 CHECK(authorization_revision > 0);
ALTER TABLE op_clients ADD COLUMN notice_revision INTEGER NOT NULL DEFAULT 1 CHECK(notice_revision > 0);
ALTER TABLE op_grants ADD COLUMN authorization_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE op_grants ADD COLUMN notice_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE op_consents ADD COLUMN authorization_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE op_consents ADD COLUMN notice_revision INTEGER NOT NULL DEFAULT 0;
UPDATE op_grants SET expires_at=0 WHERE authorization_revision=0 AND phase IN ('code','issued','revoked');
UPDATE op_consents SET expires_at=0 WHERE authorization_revision=0;
