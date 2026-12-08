ALTER TABLE client_applications ADD COLUMN submitted_at INTEGER
    CHECK (submitted_at IS NULL OR dns_verified_at IS NOT NULL);

-- 已核验的旧版申请当时已进入队列，迁移时保留其原状态。
UPDATE client_applications SET submitted_at = dns_verified_at WHERE dns_verified_at IS NOT NULL;
