ALTER TABLE login_challenges ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE;

CREATE INDEX login_challenges_user_idx ON login_challenges (user_id) WHERE user_id IS NOT NULL;
