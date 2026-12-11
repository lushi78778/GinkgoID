CREATE TABLE restore_review (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    restored_at INTEGER NOT NULL,
    reviewed_at INTEGER,
    review_id TEXT,
    CHECK ((reviewed_at IS NULL) = (review_id IS NULL))
) STRICT;
