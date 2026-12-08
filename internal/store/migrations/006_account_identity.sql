-- Keep the privacy evidence identity stable when a legacy test subject is replaced.
ALTER TABLE users ADD COLUMN legacy_subject TEXT;

CREATE TABLE account_subject_sequence (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_issued INTEGER NOT NULL CHECK (last_issued >= 66000)
) STRICT;
INSERT INTO account_subject_sequence VALUES (1, 66000);

CREATE TABLE user_login_activity (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    latest_at INTEGER NOT NULL,
    latest_ip TEXT NOT NULL,
    previous_at INTEGER,
    previous_ip TEXT
) STRICT;
