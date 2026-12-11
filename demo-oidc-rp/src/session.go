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

type cachedVerification struct {
	username  string
	expiresAt time.Time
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
	cacheKey := string(cookieDigest(key))
	if d.verifyCacheTTL > 0 {
		d.verifyMu.Lock()
		cached, ok := d.verifyCache[cacheKey]
		d.verifyMu.Unlock()
		if ok && now.Before(cached.expiresAt) {
			session.Username = cached.username
			return session, nil
		}
	}
	current, err := d.fetchUserInfo(ctx, string(token))
	if err != nil {
		return nil, err
	}
	if current.Subject != session.Subject {
		return nil, errDemoSessionInvalid
	}
	session.Username = current.Username
	if d.verifyCacheTTL > 0 {
		d.verifyMu.Lock()
		if d.verifyCache == nil {
			d.verifyCache = make(map[string]cachedVerification)
		}
		const maxVerifiedSessions = 1024
		if len(d.verifyCache) >= maxVerifiedSessions {
			for k, v := range d.verifyCache {
				if !now.Before(v.expiresAt) {
					delete(d.verifyCache, k)
				}
			}
		}
		if _, exists := d.verifyCache[cacheKey]; exists || len(d.verifyCache) < maxVerifiedSessions {
			d.verifyCache[cacheKey] = cachedVerification{username: current.Username, expiresAt: now.Add(d.verifyCacheTTL)}
		}
		d.verifyMu.Unlock()
	}
	return session, nil
}

type userInfoPayload struct {
	Subject  string `json:"sub"`
	Username string `json:"preferred_username"`
}

func (d *demo) fetchUserInfo(ctx context.Context, accessToken string) (userInfoPayload, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.userInfoURL, nil)
	if err != nil {
		return userInfoPayload{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := d.client.Do(req)
	if err != nil {
		return userInfoPayload{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return userInfoPayload{}, errDemoSessionInvalid
	case http.StatusOK:
	default:
		return userInfoPayload{}, errors.New("身份服务暂时无法核验访问权限")
	}
	var current userInfoPayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&current); err != nil {
		return userInfoPayload{}, err
	}
	return current, nil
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
	digest := cookieDigest(key)
	d.verifyMu.Lock()
	delete(d.verifyCache, string(digest))
	d.verifyMu.Unlock()
	if _, err := d.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE cookie_digest = ?", digest); err != nil {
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
