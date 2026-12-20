package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strconv"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// EmailChange 只由服务端根据当前浏览器和会话创建，不接受请求提供的账号编号。
type EmailChange struct {
	Token, Browser string
	Key            []byte
}

func (EmailChange) String() string   { return "<redacted>" }
func (EmailChange) GoString() string { return "<redacted>" }

func (c EmailChange) check(ctx context.Context, s *storage.Store, now int64) (factorProof, []byte, error) {
	p, err := proof(ctx, s, c.Token, c.Browser, now)
	if err != nil {
		return p, nil, err
	}
	if len(c.Key) < 32 || !p.recentVerified(now) {
		return p, nil, ErrForbidden
	}
	if err := editable(ctx, s, p.id); err != nil {
		return p, nil, err
	}
	var binding []byte
	if err := s.QueryRow(ctx, "SELECT binding_id FROM user_emails WHERE user_id=?", p.id).Scan(&binding); err != nil {
		return p, nil, storage.Classify(err)
	}
	return p, binding, nil
}

// 复用注册的占位挑战及同一组地址预算，用独立派生密钥隔离用途与原绑定。
func (c EmailChange) key(binding []byte) []byte {
	mac := hmac.New(sha256.New, c.Key)
	writeLenPrefixed(mac, "email-change-v1")
	writeLenPrefixed(mac, c.Token)
	mac.Write(binding)
	return mac.Sum(nil)
}

// Request 校验近期正式会话后扣减账号预算，避免更换地址绕过限制。
func (c EmailChange) Request(ctx context.Context, s *storage.Store, address, source string) (RegistrationEmail, error) {
	now := time.Now().Unix()
	p, binding, err := c.check(ctx, s, now)
	if err != nil {
		return RegistrationEmail{}, err
	}
	if err = s.WithTx(ctx, func(tx *storage.Store) error {
		return reserveBudget(ctx, tx, "email-change", digestKey(strconv.FormatInt(p.id, 10)), 5, 600, now)
	}); err != nil {
		return RegistrationEmail{}, err
	}
	return RequestRegistrationEmail(ctx, s, nil, c.key(binding), DefaultBudgetLimits(), address, source, now)
}

// ConfirmAndRenew 更换邮箱并使其他设备会话失效，同时为当前浏览器续签新会话。
func (c EmailChange) ConfirmAndRenew(ctx context.Context, s *storage.Store, h *Hasher, address, handle, code, password string) (LoginResult, error) {
	var out LoginResult
	addr, _, err := model.NormalizeEmail(address)
	if err != nil {
		return LoginResult{}, ErrInvalidInput
	}
	now := time.Now().Unix()
	p, binding, err := c.check(ctx, s, now)
	if err != nil {
		return LoginResult{}, err
	}
	hash, err := verifyAddressCode(ctx, s, c.key(binding), handle, code, lowerASCII(addr), now)
	if err != nil {
		return LoginResult{}, err
	}
	if err = s.WithTx(ctx, func(tx *storage.Store) error {
		return reserveBudget(ctx, tx, "email-password", digestKey(strconv.FormatInt(p.id, 10)), 5, 600, now)
	}); err != nil {
		return LoginResult{}, err
	}
	ok, err := CheckPassword(ctx, s, h, p.id, password)
	if err != nil {
		return LoginResult{}, err
	}
	if !ok {
		return LoginResult{}, ErrInvalidCredentials
	}
	var fresh [16]byte
	if _, err = rand.Read(fresh[:]); err != nil {
		return LoginResult{}, err
	}
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, p.id); err != nil {
			return err
		}
		at := time.Now().Unix()
		current, old, err := c.check(ctx, tx, at)
		if err != nil {
			return err
		}
		if current.id != p.id || current.version != p.version || !hmac.Equal(binding, old) {
			return ErrInvalidCredentials
		}
		if err := consumeEmailProof(ctx, tx, hash, at); err != nil {
			return err
		}
		if err := queueSecurityNotice(ctx, tx, p.id, "email_change", at); err != nil {
			return err
		}
		// 删除旧绑定同时取消仍引用它的第三方解绑通知，不能将旧消息投递给新地址。
		res, err := tx.Exec(ctx, "DELETE FROM user_emails WHERE user_id=? AND binding_id=?", p.id, binding)
		if err != nil {
			return err
		}
		if err = requireOne(res.RowsAffected()); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO user_emails(user_id,binding_id,address,address_key,verified_at) VALUES(?,?,?,?,?)", p.id, fresh[:], addr, lowerASCII(addr), at)
		if errors.Is(err, storage.ErrConflict) {
			return ErrInvalidCode
		}
		if err != nil {
			return err
		}
		out, err = bumpAndReissue(ctx, tx, current, at)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return out, nil
}
