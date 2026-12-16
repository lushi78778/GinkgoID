package identity

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// AdminTransfer 将一次交接绑定到发起浏览器和强认证会话，目标只接受不可变主体标识。
type AdminTransfer struct {
	Action, Subject, Token, Browser string
}

func (AdminTransfer) String() string   { return "<redacted>" }
func (AdminTransfer) GoString() string { return "<redacted>" }

// TransferAdmin 即使原管理员是唯一管理员，也只在接任者已可用后撤销原角色。
// 同一操作重试仅返回原结果，不能利用失效会话发起其他交接。
func TransferAdmin(ctx context.Context, s *storage.Store, in AdminTransfer) error {
	return transferAdmin(ctx, s, in, func() int64 { return time.Now().Unix() })
}

func transferAdmin(ctx context.Context, s *storage.Store, in AdminTransfer, clock func() int64) error {
	target, err := DecodeSubject(in.Subject)
	if err != nil {
		return ErrInvalidInput
	}
	for _, v := range []string{in.Token, in.Browser, in.Action} {
		if _, ok := decodeToken32(v); !ok {
			return ErrInvalidInput
		}
	}
	action := digestKey(in.Action)
	owner := digestKey("transfer:" + in.Token + ":" + in.Browser)
	// 回执与角色在同一事务提交。提交结果不明时也只读回执，不重做授权。
	receipt := func(db *storage.Store) (bool, error) {
		var saved, subject []byte
		err := db.QueryRow(ctx, "SELECT request_hash,target_subject FROM admin_transfers WHERE action_hash=?", action[:]).Scan(&saved, &subject)
		if storage.IsNoRows(err) {
			return false, nil
		}
		if err != nil {
			return false, storage.Classify(err)
		}
		if !hmac.Equal(saved, owner[:]) || !hmac.Equal(subject, target[:]) {
			return false, ErrForbidden
		}
		return true, nil
	}
	check := func(db *storage.Store) (factorProof, error) {
		now := clock()
		p, err := proof(ctx, db, in.Token, in.Browser, now)
		if err != nil {
			return p, err
		}
		if !p.admin || p.first || p.method != "verified" || now-p.issued >= 300 {
			return p, ErrForbidden
		}
		return p, nil
	}
	pre, err := check(s)
	if err != nil {
		if ok, e := receipt(s); e != nil || ok {
			return e
		}
		return err
	}
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		if ok, e := receipt(tx); e != nil || ok {
			return e
		}
		var id int64
		if err := tx.QueryRow(ctx, "SELECT id FROM users WHERE subject=?", target[:]).Scan(&id); err != nil {
			if storage.IsNoRows(err) {
				return ErrForbidden
			}
			return storage.Classify(err)
		}
		if id == pre.id {
			return ErrForbidden
		}
		for _, uid := range []int64{min(pre.id, id), max(pre.id, id)} {
			if err := tx.LockUser(ctx, uid); err != nil {
				return err
			}
		}
		p, err := check(tx)
		if err != nil {
			return err
		}
		if p.id != pre.id {
			return ErrForbidden
		}
		usable, err := IsUsableAdmin(ctx, tx, p.id)
		if err != nil {
			return err
		}
		if !usable {
			return ErrForbidden
		}
		var source []byte
		if err := tx.QueryRow(ctx, "SELECT subject FROM users WHERE id=?", p.id).Scan(&source); err != nil {
			return storage.Classify(err)
		}
		now := clock()
		// 接任前必须已经用当前安全版本完成强认证，不能只根据历史登记记录判断。
		var ready bool
		err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+adminFactors+` AND u.id=? AND a.can_edit_identity=1 AND a.client_mode='all'
 AND NOT EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin')
 AND EXISTS(SELECT 1 FROM login_credentials c WHERE c.user_id=u.id AND c.security_version=u.security_version
 AND c.purpose='session' AND c.auth_method='verified' AND c.issued_at>? AND c.issued_at<=? AND c.expires_at>?))`, id, now-300, now, now).Scan(&ready)
		if err != nil {
			return storage.Classify(err)
		}
		if !ready {
			return ErrForbidden
		}
		if err := grantAdminRole(ctx, tx, p.id, id, now); err != nil {
			return err
		}
		ok, err := IsUsableAdmin(ctx, tx, id)
		if err != nil {
			return err
		}
		if !ok {
			return ErrLastAdmin
		}
		res, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE user_id=? AND role='admin'", p.id)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
		if err := bumpSecurityVersion(ctx, tx, p.id); err != nil {
			return err
		}
		if err := roleChanges(ctx, tx, p.id, id, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO admin_transfers(action_hash,request_hash,source_subject,target_subject,completed_at) VALUES(?,?,?,?,?)", action[:], owner[:], source, target[:], now)
		return err
	})
	if err != nil && !errors.Is(err, ErrForbidden) {
		if ok, _ := receipt(s); ok {
			return nil
		}
	}
	return err
}
