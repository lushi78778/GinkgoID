-- GinkgoID 2.0 MySQL 8 迁移 0002：身份核心，与 SQLite 0002 逻辑等价。

CREATE TABLE user_passwords (
    user_id BIGINT NOT NULL PRIMARY KEY,
    encoded_hash VARBINARY(255) NOT NULL,
    changed_at BIGINT NOT NULL,
    CONSTRAINT user_passwords_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_passwords_hash_len_chk CHECK (LENGTH(encoded_hash) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE user_roles (
    user_id BIGINT NOT NULL,
    role VARCHAR(32) NOT NULL,
    granted_at BIGINT NOT NULL,
    granted_by BIGINT NULL,
    PRIMARY KEY (user_id, role),
    CONSTRAINT user_roles_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_roles_granted_by_fk FOREIGN KEY (granted_by) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT user_roles_role_chk CHECK (role IN ('admin')),
    INDEX user_roles_role_idx (role, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE account_policies (
    user_id BIGINT NOT NULL PRIMARY KEY,
    can_edit_identity TINYINT NOT NULL DEFAULT 1,
    can_bind_external TINYINT NOT NULL DEFAULT 1,
    can_close_account TINYINT NOT NULL DEFAULT 1,
    can_export_data TINYINT NOT NULL DEFAULT 1,
    client_mode VARCHAR(16) NOT NULL DEFAULT 'all',
    require_mfa TINYINT NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL,
    CONSTRAINT account_policies_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT account_policies_edit_chk CHECK (can_edit_identity IN (0, 1)),
    CONSTRAINT account_policies_bind_chk CHECK (can_bind_external IN (0, 1)),
    CONSTRAINT account_policies_close_chk CHECK (can_close_account IN (0, 1)),
    CONSTRAINT account_policies_export_chk CHECK (can_export_data IN (0, 1)),
    CONSTRAINT account_policies_client_mode_chk CHECK (client_mode IN ('all', 'allowlist')),
    CONSTRAINT account_policies_mfa_chk CHECK (require_mfa IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE account_allowed_clients (
    user_id BIGINT NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, client_id),
    CONSTRAINT account_allowed_clients_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT account_allowed_clients_client_fk FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE,
    INDEX account_allowed_clients_client_idx (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE email_challenges (
    challenge_hash BINARY(32) NOT NULL PRIMARY KEY,
    purpose VARCHAR(16) NOT NULL,
    address VARCHAR(320) NOT NULL,
    address_key VARBINARY(320) NOT NULL,
    code_mac BINARY(32) NOT NULL,
    placeholder TINYINT NOT NULL DEFAULT 0,
    failed_attempts INT NOT NULL DEFAULT 0,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT NULL,
    CONSTRAINT email_challenges_purpose_chk CHECK (purpose IN ('register', 'bind')),
    CONSTRAINT email_challenges_placeholder_chk CHECK (placeholder IN (0, 1)),
    CONSTRAINT email_challenges_attempts_chk CHECK (failed_attempts BETWEEN 0 AND 5),
    CONSTRAINT email_challenges_expiry_chk CHECK (expires_at > issued_at),
    CONSTRAINT email_challenges_placeholder_purpose_chk CHECK (purpose = 'register' OR placeholder = 0),
    INDEX email_challenges_exp_idx (expires_at),
    INDEX email_challenges_address_idx (address_key, issued_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE security_budgets (
    bucket VARCHAR(64) NOT NULL,
    key_digest BINARY(32) NOT NULL,
    window_start BIGINT NOT NULL,
    window_end BIGINT NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (bucket, key_digest, window_start),
    CONSTRAINT security_budgets_count_chk CHECK (count > 0),
    CONSTRAINT security_budgets_window_chk CHECK (window_end > window_start),
    INDEX security_budgets_exp_idx (window_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE bootstrap_tokens (
    token_hash BINARY(32) NOT NULL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT NULL,
    CONSTRAINT bootstrap_tokens_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT bootstrap_tokens_expiry_chk CHECK (expires_at > created_at),
    INDEX bootstrap_tokens_user_idx (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
