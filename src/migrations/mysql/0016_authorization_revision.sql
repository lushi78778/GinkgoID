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
