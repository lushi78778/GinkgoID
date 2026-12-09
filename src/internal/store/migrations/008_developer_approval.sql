CREATE TABLE developer_profiles (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('individual', 'organization')),
    name TEXT NOT NULL,
    contact_name TEXT NOT NULL,
    homepage TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
    review_note TEXT NOT NULL DEFAULT '',
    submitted_at INTEGER NOT NULL,
    reviewed_at INTEGER,
    reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    CHECK ((status = 'pending') = (reviewed_at IS NULL))
) STRICT;
CREATE INDEX developer_profiles_status_idx ON developer_profiles(status, submitted_at);
