-- 空值代表既有管理员登记策略；申请获批的应用只能取得核准的在线 scope。
ALTER TABLE clients ADD COLUMN authorized_scope TEXT NOT NULL DEFAULT ''
    CHECK (authorized_scope IN ('', 'openid', 'openid profile'));
ALTER TABLE clients ADD COLUMN verified_domain TEXT NOT NULL DEFAULT '';

CREATE TABLE client_applications (
    id TEXT PRIMARY KEY NOT NULL,
    applicant_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    name TEXT NOT NULL,
    responsible_name TEXT NOT NULL,
    icp_record_number TEXT NOT NULL,
    psb_record_number TEXT NOT NULL,
    processing_address TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL CHECK (json_valid(redirect_uris_json)),
    purpose TEXT NOT NULL,
    contact TEXT NOT NULL,
    privacy_policy_url TEXT NOT NULL,
    separate_handler INTEGER NOT NULL CHECK (separate_handler IN (0, 1)),
    scope TEXT NOT NULL CHECK (scope IN ('openid', 'openid profile')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    dns_verified_at INTEGER,
    review_note TEXT NOT NULL DEFAULT '',
    reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at INTEGER,
    client_id TEXT UNIQUE REFERENCES clients(id),
    created_at INTEGER NOT NULL,
    CHECK (client_id IS NULL OR status = 'approved'),
    CHECK (status = 'pending' OR dns_verified_at IS NOT NULL),
    CHECK ((status = 'pending') = (reviewed_at IS NULL))
) STRICT;
CREATE INDEX client_applications_applicant_idx ON client_applications(applicant_id, created_at);
