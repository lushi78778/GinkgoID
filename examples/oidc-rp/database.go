package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS login_flows (
    cookie_digest BLOB PRIMARY KEY,
    state TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS users (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    username TEXT NOT NULL,
    PRIMARY KEY (issuer, subject)
) STRICT;
CREATE TABLE IF NOT EXISTS sessions (
    cookie_digest BLOB PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    auth_time INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (issuer, subject) REFERENCES users(issuer, subject) ON DELETE CASCADE
) STRICT;
`

var errFlowLimit = errors.New("待完成的登录太多，请稍后重试")

func openDatabase(ctx context.Context, path string) (*sql.DB, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	dsn := url.URL{
		Scheme: "file", Path: path,
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate",
	}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func cookieDigest(cookie string) []byte {
	sum := sha256.Sum256([]byte(cookie))
	return sum[:]
}

func (d *demo) saveFlow(ctx context.Context, key, oldKey string, flow loginFlow, now time.Time) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM login_flows WHERE expires_at <= ? OR cookie_digest = ?", now.Unix(), cookieDigest(oldKey)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", now.Unix()); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO login_flows (cookie_digest, state, nonce, verifier, expires_at)
SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM login_flows) < 64
`, cookieDigest(key), flow.state, flow.nonce, flow.verifier, flow.expiresAt.Unix())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errFlowLimit
	}
	return tx.Commit()
}

func (d *demo) consumeFlow(ctx context.Context, cookie, state string, now time.Time) (loginFlow, error) {
	var flow loginFlow
	err := d.db.QueryRowContext(ctx, `
DELETE FROM login_flows WHERE cookie_digest = ? AND state = ? AND expires_at > ?
RETURNING nonce, verifier
`, cookieDigest(cookie), state, now.Unix()).Scan(&flow.nonce, &flow.verifier)
	return flow, err
}

func (d *demo) saveSession(ctx context.Context, key, oldKey string, user profile, expires time.Time) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO users (issuer, subject, username) VALUES (?, ?, ?)
ON CONFLICT (issuer, subject) DO UPDATE SET username = excluded.username
`, user.Issuer, user.Subject, user.Username); err != nil {
		return err
	}
	if oldKey != "" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE cookie_digest = ?", cookieDigest(oldKey)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (cookie_digest, issuer, subject, auth_time, expires_at)
VALUES (?, ?, ?, ?, ?)
`, cookieDigest(key), user.Issuer, user.Subject, user.authTime, expires.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *demo) sessionProfile(ctx context.Context, key string, now time.Time) (*profile, error) {
	var user profile
	err := d.db.QueryRowContext(ctx, `
SELECT u.username, u.issuer, u.subject, s.auth_time
FROM sessions s JOIN users u USING (issuer, subject)
WHERE s.cookie_digest = ? AND s.expires_at > ?
`, cookieDigest(key), now.Unix()).Scan(&user.Username, &user.Issuer, &user.Subject, &user.authTime)
	if err != nil {
		return nil, err
	}
	if user.authTime > 0 {
		t := time.Unix(user.authTime, 0).In(time.FixedZone("UTC+8", 8*60*60))
		user.AuthTime = t.Format("2006-01-02 15:04:05")
		user.AuthTimeRFC3339 = t.Format(time.RFC3339)
	}
	return &user, nil
}
