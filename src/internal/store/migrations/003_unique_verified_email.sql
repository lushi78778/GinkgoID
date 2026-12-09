-- 邮箱须一对一。邮箱格式仅允许 ASCII，NOCASE 防止大小写变体绑定多个账号。
-- 保留原始本地部分用于邮件投递。既有冲突会阻止迁移，不合并或删除账号。
CREATE UNIQUE INDEX user_emails_address_nocase_idx ON user_emails(address COLLATE NOCASE);
