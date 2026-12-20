package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// Passkeys 将站点来源固定到初始化时的 issuer，不信任请求 Host。
type Passkeys struct {
	st *storage.Store
	rp *webauthn.WebAuthn
}

// NewPasskeys 从初始化时写入的 issuer 构建 WebAuthn 配置。
func NewPasskeys(ctx context.Context, st *storage.Store) (*Passkeys, error) {
	var origin string
	if err := st.QueryRow(ctx, "SELECT issuer FROM instance_meta WHERE id=1").Scan(&origin); err != nil {
		return nil, storage.Classify(err)
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host {
		return nil, ErrInvalidInput
	}
	rp, err := webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: "GinkgoID", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}})
	if err != nil {
		return nil, err
	}
	return &Passkeys{st: st, rp: rp}, nil
}

type keyUser struct {
	id      int64
	subject []byte
	name    string
	keys    []webauthn.Credential
}

func (u keyUser) WebAuthnID() []byte                         { return u.subject }
func (u keyUser) WebAuthnName() string                       { return u.name }
func (u keyUser) WebAuthnDisplayName() string                { return u.name }
func (u keyUser) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func keyScope(browser, token string) [32]byte {
	if token == "" {
		return digestKey("get:" + browser)
	}
	return digestKey("create:" + browser + ":" + token)
}
func saveCeremony(ctx context.Context, tx *storage.Store, scope [32]byte, data *webauthn.SessionData, now int64) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM passkey_challenges WHERE scope_hash=?", scope[:]); err != nil {
		return err
	}
	hash := digestKey(data.Challenge)
	_, err = tx.Exec(ctx, "INSERT INTO passkey_challenges(scope_hash,challenge_hash,session_data,expires_at) VALUES(?,?,?,?)", scope[:], hash[:], raw, now+300)
	return err
}

// 只消费与响应匹配的挑战。签名验证在写事务外执行，失败后必须重新发起。
func (k *Passkeys) take(ctx context.Context, scope [32]byte, challenge string, now int64) (webauthn.SessionData, error) {
	var data webauthn.SessionData
	var raw []byte
	hash := digestKey(challenge)
	err := k.st.QueryRow(ctx, "SELECT session_data FROM passkey_challenges WHERE scope_hash=? AND challenge_hash=? AND expires_at>?", scope[:], hash[:], now).Scan(&raw)
	if storage.IsNoRows(err) {
		return data, ErrInvalidCredentials
	}
	if err != nil {
		return data, storage.Classify(err)
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return data, err
	}
	res, err := k.st.Exec(ctx, "DELETE FROM passkey_challenges WHERE scope_hash=? AND challenge_hash=? AND expires_at>?", scope[:], hash[:], now)
	if err != nil {
		return data, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return data, err
	}
	if n != 1 {
		return data, ErrInvalidCredentials
	}
	return data, nil
}

func registrationUser(ctx context.Context, st *storage.Store, token, browser string, now int64) (keyUser, error) {
	var u keyUser
	p, err := proof(ctx, st, token, browser, now)
	if err != nil {
		return u, err
	}
	if p.method == "external" || p.first || now-p.issued >= 300 {
		return u, ErrForbidden
	}
	u.id = p.id
	if err := editable(ctx, st, u.id); err != nil {
		return u, err
	}
	if err := st.QueryRow(ctx, "SELECT subject,username FROM users WHERE id=?", u.id).Scan(&u.subject, &u.name); err != nil {
		return u, storage.Classify(err)
	}
	rows, err := st.Query(ctx, "SELECT credential FROM login_passkeys WHERE user_id=?", u.id)
	if err != nil {
		return u, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var key webauthn.Credential
		if err := rows.Scan(&raw); err != nil {
			return u, storage.Classify(err)
		}
		if err := json.Unmarshal(raw, &key); err != nil {
			return u, err
		}
		u.keys = append(u.keys, key)
	}
	return u, storage.Classify(rows.Err())
}

// BeginRegistration 仅接受最近五分钟的正式会话。冻结凭据也计入上限并排除重复登记。
func (k *Passkeys) BeginRegistration(ctx context.Context, token, browser string, now int64) (*protocol.CredentialCreation, error) {
	u, err := registrationUser(ctx, k.st, token, browser, now)
	if err != nil {
		return nil, err
	}
	if len(u.keys) >= 10 {
		return nil, ErrForbidden
	}
	var excluded []protocol.CredentialDescriptor
	for _, key := range u.keys {
		excluded = append(excluded, key.Descriptor())
	}
	options, data, err := k.rp.BeginRegistration(u, webauthn.WithExclusions(excluded))
	if err != nil {
		return nil, err
	}
	err = k.st.WithTx(ctx, func(tx *storage.Store) error { return saveCeremony(ctx, tx, keyScope(browser, token), data, now) })
	if err != nil {
		return nil, err
	}
	return options, nil
}

// FinishRegistration 在锁内复核近期认证和账号策略，新增凭据保留现有会话。
func (k *Passkeys) FinishRegistration(ctx context.Context, token, browser string, response []byte, clock func() int64) error {
	now := clock()
	if len(response) > 65536 {
		return ErrInvalidInput
	}
	u, err := registrationUser(ctx, k.st, token, browser, now)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return ErrInvalidCredentials
	}
	data, err := k.take(ctx, keyScope(browser, token), parsed.Response.CollectedClientData.Challenge, now)
	if err != nil {
		return err
	}
	key, err := k.rp.CreateCredential(u, data, parsed)
	if err != nil || !key.Flags.UserVerified || len(key.ID) == 0 || len(key.ID) > 1023 || !bytes.Equal(key.ID, parsed.RawID) {
		return ErrInvalidCredentials
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(key.ID)
	return withProof(ctx, k.st, token, browser, clock, func(tx *storage.Store, p factorProof, now int64) error {
		if p.method == "external" || p.first || p.id != u.id || now-p.issued >= 300 {
			return ErrForbidden
		}
		if err := editable(ctx, tx, p.id); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM login_passkeys WHERE user_id=?", p.id).Scan(&count); err != nil {
			return storage.Classify(err)
		}
		if count >= 10 {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, "INSERT INTO login_passkeys(key_hash,user_id,credential,created_at) VALUES(?,?,?,?)", hash[:], p.id, raw, now); err != nil {
			return err
		}
		return nil
	})
}

// BeginLogin 使用可发现凭据，发起时不查询账号。来源键必须由可信入口提供。
func (k *Passkeys) BeginLogin(ctx context.Context, browser, source string, now int64) (*protocol.CredentialAssertion, error) {
	if _, ok := decodeToken32(browser); !ok || strings.TrimSpace(source) == "" {
		return nil, ErrInvalidInput
	}
	options, data, err := k.rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	err = k.st.WithTx(ctx, func(tx *storage.Store) error {
		if err := reserveBudget(ctx, tx, "passkey-source", digestKey(source), 30, 900, now); err != nil {
			return err
		}
		return saveCeremony(ctx, tx, keyScope(browser, ""), data, now)
	})
	if err != nil {
		return nil, err
	}
	return options, nil
}

func editable(ctx context.Context, s *storage.Store, id int64) error {
	ok, _, err := CheckAccountAction(ctx, s, id, ActionEditIdentity)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

// FinishLogin 先校验签名，随后在用户锁下核对凭据快照和当前策略。计数异常只提交冻结，不签会话。
func (k *Passkeys) FinishLogin(ctx context.Context, browser string, response []byte, now int64) (LoginResult, error) {
	if len(response) > 65536 {
		return LoginResult{}, ErrInvalidInput
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil || len(parsed.RawID) == 0 || len(parsed.RawID) > 1023 {
		return LoginResult{}, ErrInvalidCredentials
	}
	data, err := k.take(ctx, keyScope(browser, ""), parsed.Response.CollectedClientData.Challenge, now)
	if err != nil {
		return LoginResult{}, err
	}
	hash := sha256.Sum256(parsed.RawID)
	var u keyUser
	var raw []byte
	var version int64
	err = k.st.QueryRow(ctx, `SELECT u.id,u.subject,u.username,u.security_version,k.credential FROM login_passkeys k JOIN users u ON k.user_id=u.id
 WHERE k.key_hash=? AND k.frozen_at IS NULL AND u.status='active'`, hash[:]).Scan(&u.id, &u.subject, &u.name, &version, &raw)
	if storage.IsNoRows(err) {
		return LoginResult{}, ErrInvalidCredentials
	}
	if err != nil {
		return LoginResult{}, storage.Classify(err)
	}
	var stored webauthn.Credential
	if err := json.Unmarshal(raw, &stored); err != nil {
		return LoginResult{}, err
	}
	u.keys = []webauthn.Credential{stored}
	_, key, err := k.rp.ValidatePasskeyLogin(func(id, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(id, stored.ID) || !bytes.Equal(handle, u.subject) {
			return nil, ErrInvalidCredentials
		}
		return u, nil
	}, data, parsed)
	if err != nil || !key.Flags.UserVerified {
		return LoginResult{}, ErrInvalidCredentials
	}
	payload, err := json.Marshal(key)
	if err != nil {
		return LoginResult{}, err
	}
	var out LoginResult
	err = k.st.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, u.id); err != nil {
			return err
		}
		var current []byte
		p := factorProof{id: u.id, browser: digestKey(browser), version: version}
		var required, ready bool
		err := tx.QueryRow(ctx, `SELECT k.credential,a.require_mfa,
 EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin'),
 EXISTS(SELECT 1 FROM login_totp t JOIN login_recovery_codes c ON c.user_id=t.user_id WHERE t.user_id=u.id AND t.recovery_hash IS NULL)
 FROM users u JOIN account_policies a ON a.user_id=u.id JOIN user_emails e ON e.user_id=u.id JOIN login_passkeys k ON k.user_id=u.id
 WHERE u.id=? AND u.status='active' AND u.security_version=? AND k.key_hash=? AND k.frozen_at IS NULL`, u.id, version, hash[:]).Scan(&current, &required, &p.admin, &ready)
		if storage.IsNoRows(err) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return storage.Classify(err)
		}
		if !bytes.Equal(raw, current) {
			return ErrInvalidCredentials
		}
		if key.Authenticator.CloneWarning {
			if _, err := tx.Exec(ctx, "UPDATE login_passkeys SET frozen_at=? WHERE key_hash=?", now, hash[:]); err != nil {
				return err
			}
			return bumpSecurityVersion(ctx, tx, u.id)
		}
		if required && !ready {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, "UPDATE login_passkeys SET credential=? WHERE key_hash=?", payload, hash[:]); err != nil {
			return err
		}
		out, err = issueVerifiedSession(ctx, tx, p, now)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	if out.Token == "" {
		return LoginResult{}, ErrInvalidCredentials
	}
	return out, nil
}

// Remove 只允许本人使用近期正式会话移除。现阶段必须保留密码，强制 MFA 账号还须有可用动态码。
func (k *Passkeys) Remove(ctx context.Context, token, browser string, id []byte, clock func() int64) error {
	hash := sha256.Sum256(id)
	return k.removeHash(ctx, token, browser, hash, clock, nil)
}

// RemoveByReference 仅接受本地摘要，事务内再按当前用户限定删除范围。
func (k *Passkeys) RemoveByReference(ctx context.Context, token, browser, ref string, clock func() int64) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(ref)
	if err != nil || len(b) != 32 {
		return ErrInvalidInput
	}
	return k.removeHash(ctx, token, browser, [32]byte(b), clock, nil)
}

// RemoveByReferenceAndRenew 移除通行密钥并使其他设备失效，同时为当前浏览器续签新会话。
func (k *Passkeys) RemoveByReferenceAndRenew(ctx context.Context, token, browser, ref string, clock func() int64) (LoginResult, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(ref)
	if err != nil || len(b) != 32 {
		return LoginResult{}, ErrInvalidInput
	}
	var out LoginResult
	if err := k.removeHash(ctx, token, browser, [32]byte(b), clock, &out); err != nil {
		return LoginResult{}, err
	}
	return out, nil
}

// PasskeySummary 不向页面暴露公钥、设备信息或原始凭据。
type PasskeySummary struct {
	Reference, Created string
	Frozen             bool
}

func (k *Passkeys) Summaries(ctx context.Context, userID int64) ([]PasskeySummary, error) {
	rows, err := k.st.Query(ctx, "SELECT key_hash,created_at,frozen_at IS NOT NULL FROM login_passkeys WHERE user_id=? ORDER BY created_at,key_hash", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PasskeySummary
	for rows.Next() {
		var hash []byte
		var created int64
		var item PasskeySummary
		if err := rows.Scan(&hash, &created, &item.Frozen); err != nil {
			return nil, storage.Classify(err)
		}
		item.Reference = base64.RawURLEncoding.EncodeToString(hash)
		item.Created = time.Unix(created, 0).UTC().Format(time.RFC3339)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (k *Passkeys) removeHash(ctx context.Context, token, browser string, hash [32]byte, clock func() int64, renew *LoginResult) error {
	return withProof(ctx, k.st, token, browser, clock, func(tx *storage.Store, p factorProof, now int64) error {
		if p.method == "external" || p.first || now-p.issued >= 300 {
			return ErrForbidden
		}
		if err := editable(ctx, tx, p.id); err != nil {
			return err
		}
		policy, err := PolicyOf(ctx, tx, p.id)
		if err != nil {
			return err
		}
		var password, totp bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_passwords WHERE user_id=?),EXISTS(SELECT 1 FROM login_totp WHERE user_id=? AND recovery_hash IS NULL)`, p.id, p.id).Scan(&password, &totp)
		if err != nil {
			return storage.Classify(err)
		}
		if !password || (policy.RequireMFA && !totp) {
			return ErrForbidden
		}
		res, err := tx.Exec(ctx, "DELETE FROM login_passkeys WHERE user_id=? AND key_hash=?", p.id, hash[:])
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		if renew != nil {
			var err error
			*renew, err = bumpAndReissue(ctx, tx, p, now)
			return err
		}
		return bumpSecurityVersion(ctx, tx, p.id)
	})
}
