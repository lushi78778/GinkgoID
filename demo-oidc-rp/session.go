package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

var errDemoSessionInvalid = errors.New("Demo 会话已失效")
var errDemoNeedsRenewal = errors.New("访问令牌已到期")

type demoSession struct {
	profile
	tokenCiphertext []byte
	tokenExpiresAt  int64
}

func (d *demo) checkSession(ctx context.Context, key string, now time.Time) (*demoSession, error) {
	session, err := d.loadSession(ctx, key, now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errDemoSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	token, err := d.tokenCipher.Open(nil, nil, session.tokenCiphertext, cookieDigest(key))
	if err != nil {
		return nil, errDemoSessionInvalid
	}
	if session.tokenExpiresAt <= now.Unix() {
		return nil, errDemoNeedsRenewal
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.userInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errDemoSessionInvalid
	case http.StatusOK:
	default:
		return nil, errors.New("身份服务暂时无法核验访问权限")
	}
	var current struct {
		Subject  string `json:"sub"`
		Username string `json:"preferred_username"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&current); err != nil {
		return nil, err
	}
	if current.Subject != session.Subject {
		return nil, errDemoSessionInvalid
	}
	session.Username = current.Username
	return session, nil
}

func (d *demo) sessionStatus(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, err = d.checkSession(r.Context(), cookie.Value, time.Now())
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errDemoNeedsRenewal):
		w.WriteHeader(http.StatusConflict)
	case errors.Is(err, errDemoSessionInvalid):
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (d *demo) removeSession(w http.ResponseWriter, r *http.Request, key string) error {
	if _, err := d.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE cookie_digest = ?", cookieDigest(key)); err != nil {
		return err
	}
	setDemoCookie(w, sessionCookie, "", -1)
	return nil
}

func (d *demo) endRenewal(w http.ResponseWriter, r *http.Request, key string) {
	if err := d.removeSession(w, r, key); err != nil {
		d.databaseError(w, err)
		return
	}
	http.Redirect(w, r, "/?authorization_ended=1", http.StatusSeeOther)
}
