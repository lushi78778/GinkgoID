-- GinkgoID 2.0 MySQL 8 基线（版本 1），与 SQLite 基线逻辑等价。
-- 时间统一为 UTC Unix 秒 BIGINT；随机主体与摘要使用 BINARY；唯一业务键使用 VARBINARY 避免排序规则等价。

CREATE TABLE instance_meta (
    id TINYINT NOT NULL PRIMARY KEY,
    instance_id BINARY(16) NOT NULL,
    issuer VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    CONSTRAINT instance_meta_single_row CHECK (id = 1),
    CONSTRAINT instance_meta_id_len CHECK (LENGTH(instance_id) = 16)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE users (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    subject BINARY(16) NOT NULL,
    username VARCHAR(64) NOT NULL,
    username_key VARBINARY(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    security_version BIGINT NOT NULL DEFAULT 0,
    policy_version BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    CONSTRAINT users_subject_uq UNIQUE (subject),
    CONSTRAINT users_username_key_uq UNIQUE (username_key),
    CONSTRAINT users_status_chk CHECK (status IN ('pending', 'active', 'disabled', 'closing', 'deleted')),
    CONSTRAINT users_security_version_chk CHECK (security_version >= 0),
    CONSTRAINT users_policy_version_chk CHECK (policy_version >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE user_emails (
    user_id BIGINT NOT NULL PRIMARY KEY,
    binding_id BINARY(16) NOT NULL,
    address VARCHAR(320) NOT NULL,
    address_key VARBINARY(320) NOT NULL,
    verified_at BIGINT NOT NULL,
    CONSTRAINT user_emails_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_emails_binding_uq UNIQUE (binding_id),
    CONSTRAINT user_emails_address_key_uq UNIQUE (address_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE clients (
    client_id VARCHAR(64) NOT NULL PRIMARY KEY,
    secret_digest BINARY(32) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    created_at BIGINT NOT NULL,
    CONSTRAINT clients_status_chk CHECK (status IN ('active', 'paused', 'deleted')),
    CONSTRAINT clients_secret_len_chk CHECK (LENGTH(secret_digest) = 32)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE authorization_codes (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    digest BINARY(32) NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    user_id BIGINT NOT NULL,
    redirect_uri VARCHAR(2048) NOT NULL,
    scope VARCHAR(255) NOT NULL,
    pkce_challenge CHAR(43) NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT NULL,
    invalidated_at BIGINT NULL,
    CONSTRAINT codes_digest_uq UNIQUE (digest),
    CONSTRAINT codes_client_fk FOREIGN KEY (client_id) REFERENCES clients(client_id),
    CONSTRAINT codes_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT codes_pkce_len_chk CHECK (LENGTH(pkce_challenge) = 43),
    CONSTRAINT codes_expiry_chk CHECK (expires_at > created_at),
    CONSTRAINT codes_terminal_chk CHECK (used_at IS NULL OR invalidated_at IS NULL),
    INDEX codes_client_idx (client_id),
    INDEX codes_user_idx (user_id),
    INDEX codes_exp_idx (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
