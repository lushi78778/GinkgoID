package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func passkeyTestAuthData(flags byte, count uint32) []byte {
	rp := sha256.Sum256([]byte("id.example.org"))
	return binary.BigEndian.AppendUint32(append(rp[:], flags), count)
}

func passkeyTestClientData(t *testing.T, ceremony string, challenge []byte) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"type": ceremony, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": "https://id.example.org",
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func passkeyTestResponse(t *testing.T, id []byte, response map[string][]byte) string {
	t.Helper()
	values := make(map[string]string, len(response))
	for name, value := range response {
		values[name] = base64.RawURLEncoding.EncodeToString(value)
	}
	rawID := base64.RawURLEncoding.EncodeToString(id)
	payload, err := json.Marshal(map[string]any{
		"type": "public-key", "id": rawID, "rawId": rawID, "response": values, "clientExtensionResults": map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// 仅模拟认证器生成数据，注册、签名验证、挑战核销和会话均使用正式实现。
func TestPasskeyLifecycle(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		k, err := testSite(t, st).NewPasskeys()
		if err != nil {
			t.Fatal(err)
		}
		browser := NewBrowserToken()
		u := registerUser(t, st, h, "visitor", "visitor@example.org", "src", now)
		bootstrapUsableAdmin(t, st, h, "siteadmin", "root@example.org", now)
		login := func(name, pw string) string {
			t.Helper()
			r, err := LoginPassword(ctx, st, h, name, pw, "src", browser, now)
			if err != nil {
				t.Fatal(err)
			}
			return r.Token
		}
		if _, err := k.BeginRegistration(ctx, login("siteadmin", "admin-password-123"), browser, now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		token := login("visitor", "user-password-123")
		if _, err := k.BeginRegistration(ctx, token, browser, now+300); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		start, err := k.BeginRegistration(ctx, token, browser, now)
		if err != nil {
			t.Fatal(err)
		}
		create := start.Response
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := cbor.Marshal(map[int]any{
			1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32)),
		})
		if err != nil {
			t.Fatal(err)
		}
		credentialID := []byte("test-passkey-credential-id")
		attested := passkeyTestAuthData(0x45, 0)
		attested = append(attested, make([]byte, 16)...)
		attested = binary.BigEndian.AppendUint16(attested, uint16(len(credentialID)))
		attested = append(attested, credentialID...)
		attested = append(attested, pub...)
		attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": attested})
		if err != nil {
			t.Fatal(err)
		}
		registration := passkeyTestResponse(t, credentialID, map[string][]byte{
			"clientDataJSON":    passkeyTestClientData(t, "webauthn.create", create.Challenge),
			"attestationObject": attestation,
		})

		if err := k.FinishRegistration(ctx, token, browser, []byte(registration), atUnix(now)); err != nil {
			t.Fatal(err)
		}
		if id, err := SessionUser(ctx, st, token, browser, now); id != u.ID || err != nil {
			t.Fatalf("添加通行密钥后应保持当前会话有效: id=%d err=%v", id, err)
		}
		handle, err := base64.RawURLEncoding.DecodeString(u.Subject)
		if err != nil {
			t.Fatal(err)
		}
		assertion := func(flags byte, count uint32, owner []byte, wrongOrigin bool) []byte {
			t.Helper()
			start, err := k.BeginLogin(ctx, browser, "src", now)
			if err != nil {
				t.Fatal(err)
			}
			client := passkeyTestClientData(t, "webauthn.get", start.Response.Challenge)
			if wrongOrigin {
				client = bytes.ReplaceAll(client, []byte("id.example.org"), []byte("wrong.example.org"))
			}
			auth := passkeyTestAuthData(flags, count)
			ch := sha256.Sum256(client)
			digest := sha256.Sum256(append(append([]byte{}, auth...), ch[:]...))
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			return []byte(passkeyTestResponse(t, credentialID, map[string][]byte{"clientDataJSON": client, "authenticatorData": auth, "signature": sig, "userHandle": owner}))
		}
		deny := func(b string, r []byte, at int64) {
			t.Helper()
			if _, err := k.FinishLogin(ctx, b, r, at); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("应当拒绝: %v", err)
			}
		}
		deny(browser, assertion(1, 1, handle, false), now)
		deny(browser, assertion(5, 1, []byte("wrong"), false), now)
		deny(browser, assertion(5, 1, handle, true), now)
		deny(browser, assertion(5, 1, handle, false), now+300)
		cancelled := assertion(5, 1, handle, false)
		if err := LogoutBrowser(ctx, st, browser); err != nil {
			t.Fatal(err)
		}
		deny(browser, cancelled, now)
		old := assertion(5, 1, handle, false)
		valid := assertion(5, 1, handle, false)
		deny(browser, old, now)
		deny(NewBrowserToken(), valid, now)
		type answer struct {
			r   LoginResult
			err error
		}
		ch := make(chan answer, 2)
		for range 2 {
			go func() { r, err := k.FinishLogin(ctx, browser, valid, now); ch <- answer{r, err} }()
		}
		x, y := <-ch, <-ch
		if x.err != nil {
			x, y = y, x
		}
		if x.err != nil || !errors.Is(y.err, ErrInvalidCredentials) {
			t.Fatalf("并发断言: %v / %v", x.err, y.err)
		}
		if id, err := SessionUser(ctx, st, x.r.Token, browser, now); id != u.ID || err != nil {
			t.Fatal(err)
		}
		deny(browser, valid, now)
		deny(browser, assertion(5, 1, handle, false), now)
		deny(browser, assertion(5, 2, handle, false), now)
		if _, err := SessionUser(ctx, st, x.r.Token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		token = login("visitor", "user-password-123")
		view, err := (Operator{token, browser}).Account(ctx, st, now, nil)
		items := view.Passkeys
		if err != nil || len(items) != 1 {
			t.Fatal(err)
		}
		if _, err := k.RemoveByReferenceAndRenew(ctx, token, browser, "invalid", atUnix(now)); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(err)
		}
		if _, err := k.RemoveByReferenceAndRenew(ctx, token, browser, items[0].Reference, advancingClock(now+299, now+300)); !errors.Is(err, ErrForbidden) {
			t.Fatal("等待账号锁期间认证过期仍可移除通行密钥", err)
		}
		renewed, err := k.RemoveByReferenceAndRenew(ctx, token, browser, items[0].Reference, atUnix(now))
		if err != nil {
			t.Fatal(err)
		}
		if id, err := SessionUser(ctx, st, renewed.Token, browser, now); err != nil || id != u.ID {
			t.Fatal(err)
		}
		if _, err := SessionUser(ctx, st, token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		var n int
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM login_passkeys WHERE user_id=?", u.ID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("移除后数量 %d: %v", n, err)
		}
	})
}

// 即使在历史数据缺少本地密码时，也不能移除账号最后的登录方式。
func TestKeepLastPasskey(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		bootstrapUsableAdmin(t, st, h, "siteowner", "owner@example.org", now)
		u := registerUser(t, st, h, "visitor", "visitor@example.org", "src", now)
		browser := NewBrowserToken()
		id := []byte("synthetic-key")
		hash := sha256.Sum256(id)
		keys, err := testSite(t, st).NewPasskeys()
		if err != nil {
			t.Fatal(err)
		}
		session, err := LoginPassword(ctx, st, h, u.Username, "user-password-123", "source", browser, now)
		if err != nil {
			t.Fatal(err)
		}
		err = st.WithTx(ctx, func(tx *storage.Store) error {
			if err := tx.LockUser(ctx, u.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "INSERT INTO login_passkeys(key_hash,user_id,credential,created_at) VALUES(?,?,?,?)", hash[:], u.ID, []byte("{}"), now); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM user_passwords WHERE user_id=?", u.ID); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keys.RemoveByReferenceAndRenew(ctx, session.Token, browser, base64.RawURLEncoding.EncodeToString(hash[:]), atUnix(now)); !errors.Is(err, ErrForbidden) {
			t.Fatal("未拒绝移除最后登录方式", err)
		}
		if view, err := (Operator{session.Token, browser}).Account(ctx, st, now, nil); err != nil || len(view.Passkeys) != 1 {
			t.Fatal("凭据丢失", err)
		}
	})
}
