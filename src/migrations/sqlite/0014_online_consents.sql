-- 可复用的在线同意独立于一次性授权。无历史同意迁入。
CREATE TABLE op_consents (
 consent_key BLOB NOT NULL PRIMARY KEY CHECK(length(consent_key)=32),
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES op_clients(client_id) ON DELETE CASCADE,
 session_key BLOB NOT NULL CHECK(length(session_key)=32),
 scope TEXT NOT NULL,
 policy_version TEXT NOT NULL,
 notice_digest BLOB NOT NULL CHECK(length(notice_digest)=32),
 security_version INTEGER NOT NULL,
 accepted_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX op_consent_user_idx ON op_consents(user_id,client_id);
CREATE INDEX op_consent_client_idx ON op_consents(client_id);
CREATE INDEX op_consent_session_idx ON op_consents(session_key);
CREATE INDEX op_consent_expiry_idx ON op_consents(expires_at,consent_key);
