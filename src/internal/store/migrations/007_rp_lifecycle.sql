ALTER TABLE clients ADD COLUMN deleted_at INTEGER;
ALTER TABLE clients ADD COLUMN paused_by_admin INTEGER NOT NULL DEFAULT 0
    CHECK (paused_by_admin IN (0, 1));

-- 历史停用未记录操作人，恢复由管理员决定。
UPDATE clients SET paused_by_admin = 1 WHERE disabled_at IS NOT NULL;

-- 原申请人已注销的客户端不再开放恢复。
UPDATE clients SET deleted_at = disabled_at, secret_hash = zeroblob(32)
WHERE disabled_at IS NOT NULL AND verified_domain <> ''
  AND NOT EXISTS (SELECT 1 FROM client_applications a WHERE a.client_id = clients.id);
