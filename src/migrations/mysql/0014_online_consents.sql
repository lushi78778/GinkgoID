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
