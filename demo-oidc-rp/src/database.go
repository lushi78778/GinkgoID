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

type flowLimitError struct {
	retryAfterSeconds int64
}

const (
	loginFlowLimit   = 48
	renewalFlowLimit = 16
)

func (e *flowLimitError) Error() string { return "待完成的 Demo 登录已达上限" }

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
	if err := migrateDatabase(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func migrateDatabase(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 1 {
		return errors.New("Demo 数据库版本高于当前程序")
	}
	if version == 0 {
		if _, err := tx.ExecContext(ctx, `
ALTER TABLE login_flows ADD COLUMN renewal_session BLOB;
ALTER TABLE sessions ADD COLUMN access_ciphertext BLOB;
ALTER TABLE sessions ADD COLUMN access_expires_at INTEGER NOT NULL DEFAULT 0;
DELETE FROM sessions WHERE access_ciphertext IS NULL;
PRAGMA user_version = 1;
`); err != nil {
			return err
		}
	}
	return tx.Commit()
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
	if len(flow.renewalSession) == 0 {
		// 普通登录满额时清理最早过期的待办，为本次登录留位，续期不参与淘汰。
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_flows WHERE cookie_digest IN (
			SELECT cookie_digest FROM login_flows WHERE renewal_session IS NULL
			ORDER BY expires_at DESC, rowid DESC LIMIT -1 OFFSET ?)`, loginFlowLimit-1); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_flows WHERE renewal_session = ?`, flow.renewalSession); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO login_flows (cookie_digest, state, nonce, verifier, expires_at, renewal_session)
	SELECT ?, ?, ?, ?, ?, ? WHERE ? OR (SELECT COUNT(*) FROM login_flows WHERE renewal_session IS NOT NULL) < ?
	`, cookieDigest(key), flow.state, flow.nonce, flow.verifier, flow.expiresAt.Unix(), flow.renewalSession, len(flow.renewalSession) == 0, renewalFlowLimit)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var nextExpiry int64
		if err := tx.QueryRowContext(ctx, "SELECT MIN(expires_at) FROM login_flows WHERE renewal_session IS NOT NULL").Scan(&nextExpiry); err != nil {
			return err
		}
		return &flowLimitError{retryAfterSeconds: max(1, nextExpiry-now.Unix())}
	}
	return tx.Commit()
}

func (d *demo) consumeFlow(ctx context.Context, cookie, state string, now time.Time) (loginFlow, error) {
	var flow loginFlow
	err := d.db.QueryRowContext(ctx, `
DELETE FROM login_flows WHERE cookie_digest = ? AND state = ? AND expires_at > ?
RETURNING nonce, verifier, renewal_session
`, cookieDigest(cookie), state, now.Unix()).Scan(&flow.nonce, &flow.verifier, &flow.renewalSession)
	return flow, err
}

func (d *demo) saveSession(ctx context.Context, key, oldKey string, user authenticatedUser, expires time.Time) error {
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
INSERT INTO sessions (cookie_digest, issuer, subject, auth_time, expires_at, access_ciphertext, access_expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
`, cookieDigest(key), user.Issuer, user.Subject, user.authTime, expires.Unix(),
		d.tokenCipher.Seal(nil, nil, []byte(user.token.AccessToken), cookieDigest(key)), user.token.Expiry.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *demo) loadSession(ctx context.Context, key string, now time.Time) (*demoSession, error) {
	var user demoSession
	err := d.db.QueryRowContext(ctx, `
SELECT u.username, u.issuer, u.subject, s.auth_time, s.access_ciphertext, s.access_expires_at
FROM sessions s JOIN users u USING (issuer, subject)
WHERE s.cookie_digest = ? AND s.expires_at > ?
`, cookieDigest(key), now.Unix()).Scan(&user.Username, &user.Issuer, &user.Subject, &user.authTime, &user.tokenCiphertext, &user.tokenExpiresAt)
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

func (d *demo) renewSession(ctx context.Context, key string, user authenticatedUser, now time.Time) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
UPDATE sessions SET access_ciphertext = ?, access_expires_at = ?, auth_time = ?
WHERE cookie_digest = ? AND issuer = ? AND subject = ? AND expires_at > ?
`, d.tokenCipher.Seal(nil, nil, []byte(user.token.AccessToken), cookieDigest(key)),
		user.token.Expiry.Unix(), user.authTime, cookieDigest(key), user.Issuer, user.Subject, now.Unix())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errDemoSessionInvalid
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET username = ? WHERE issuer = ? AND subject = ?", user.Username, user.Issuer, user.Subject); err != nil {
		return err
	}
	return tx.Commit()
}
