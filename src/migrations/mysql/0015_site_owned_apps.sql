-- 站点自有 RP 的管理权限属于站点。portal_apps.owner_id 仅保留登记人。
CREATE TABLE site_owned_apps (
 app_id VARCHAR(32) NOT NULL PRIMARY KEY,
 FOREIGN KEY(app_id) REFERENCES portal_apps(app_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- 2.0.3 的离线登记与审计在同一事务。仅按该证据迁入，普通管理员申请不自动变为站点所有。
INSERT INTO site_owned_apps(app_id)
SELECT DISTINCT p.app_id FROM portal_apps p
JOIN management_events e ON e.target=p.app_id AND e.operation='site_submit';
