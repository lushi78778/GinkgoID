package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// siteOwner 仅供持有独占实例锁的运维命令使用。在线自审单独记录审计原因。
func siteOwner(ctx context.Context, tx *storage.Store, name string) (int64, error) {
	var id int64
	if err := tx.QueryRow(ctx, "SELECT id FROM users WHERE username_key=?", name).Scan(&id); err != nil {
		return 0, err
	}
	if err := requireUsableAdmin(ctx, tx, id); err != nil {
		return 0, err
	}
	count, err := CountUsableAdmins(ctx, tx)
	if err != nil {
		return 0, err
	}
	if count != 1 {
		return 0, FieldError("本地自有应用须由唯一可用管理员登记，多管理员站点使用正常审核流程")
	}
	return id, nil
}

// PrepareSiteApp 记录站点自有应用的待核验申请，返回有效期内的 DNS 证明。
func PrepareSiteApp(ctx context.Context, st *storage.Store, owner string, a Application, now int64) (Application, error) {
	if err := a.validate(); err != nil {
		return Application{}, err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Application{}, err
	}
	a.ID, a.Revision, a.Stage, a.Proof, a.Deadline = hex.EncodeToString(raw[:]), 1, "dns", NewBrowserToken(), now+86400
	a.SiteOwned = true
	err := st.WithTx(ctx, func(tx *storage.Store) error {
		id, err := siteOwner(ctx, tx, owner)
		if err != nil {
			return err
		}
		a.Owner = id
		if err := releaseExpiredReview(ctx, tx, a.Domain, now); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM portal_apps WHERE reserved_domain=?)", a.Domain).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return FieldError("该域名已被已验证的申请或应用保留")
		}
		_, err = tx.Exec(ctx, `INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason) VALUES(?,?,1,?,?,?,?,?,?,?,'dns',?,?,'')`, a.ID, id, a.Title, a.Domain, a.Privacy, a.Redirect, a.Logout, a.Offline, a.Introspect, a.Proof, a.Deadline)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO site_owned_apps(app_id) VALUES(?)", a.ID); err != nil {
			return err
		}
		return auditManagement(ctx, tx, id, a.ID, "site_submit", "本地站点自有应用登记", now)
	})
	if err != nil {
		return Application{}, err
	}
	return a, nil
}

// ActivateSiteApp 原子启用自有应用和无个人邮箱的共享演示账号。
// lookup 为空仅供独占运维命令显式确认自有域名，审计区分人工确认与 DNS 核验。
// 账号从创建时即锁定全部身份编辑功能和客户端范围，密码仅以 Argon2id 摘要入库。
func ActivateSiteApp(ctx context.Context, st *storage.Store, h *Hasher, owner, appID, username, password string, lookup TXTLookup) (string, error) {
	name, err := model.NormalizeUsername(username)
	if err != nil || ValidatePassword(password) != nil {
		return "", ErrInvalidInput
	}
	a, err := loadApp(ctx, st, appID)
	if err != nil {
		return "", err
	}
	if !a.SiteOwned || a.Stage != "dns" || a.Deadline <= time.Now().Unix() {
		return "", ErrInvalidState
	}
	if err := a.validate(); err != nil {
		return "", err
	}
	reason := "本地运维人工确认自有域名后启用应用"
	if lookup != nil {
		dnsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		records, err := lookup(dnsCtx, "_ginkgoid."+a.Domain+".")
		cancel()
		if err != nil || !slices.Contains(records, "ginkgoid="+a.Proof) {
			return "", FieldError("未找到匹配的 DNS TXT 记录")
		}
		reason = "本地核验 DNS 后启用自有应用"
	}
	encoded, err := h.HashContext(ctx, password)
	if err != nil {
		return "", err
	}
	secret := NewBrowserToken()
	digest := digestKey(secret)
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		actor, err := siteOwner(ctx, tx, owner)
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		current, err := loadApp(ctx, tx, appID)
		if err != nil {
			return err
		}
		if current != a || current.Deadline <= now {
			return ErrInvalidState
		}
		if err := releaseExpiredReview(ctx, tx, a.Domain, now); err != nil {
			return err
		}
		if err := registerClient(ctx, tx, a, digest, "active", now); err != nil {
			return err
		}
		res, err := tx.Exec(ctx, "UPDATE portal_apps SET stage='active',revision=revision+1,reserved_domain=domain,proof='',deadline=0 WHERE app_id=? AND revision=?", a.ID, a.Revision)
		if err != nil {
			return err
		}
		if err = requireOne(res.RowsAffected()); err != nil {
			return err
		}
		u, err := insertAccount(ctx, tx, nil, name, StatusActive, now)
		if err != nil {
			return err
		}
		id := u.ID
		if err := insertPassword(ctx, tx, id, encoded, now); err != nil {
			return err
		}
		if err := writePolicy(ctx, tx, id, Policy{ClientMode: ClientModeAllowlist, UpdatedAt: now}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO account_allowed_clients(user_id,client_id,created_at) VALUES(?,?,?)", id, a.ID, now); err != nil {
			return err
		}
		if err := auditManagement(ctx, tx, actor, a.ID, "site_approve", reason, now); err != nil {
			return err
		}
		return auditManagement(ctx, tx, actor, u.Subject, "site_shared", "本地创建仅允许指定应用的共享演示账号", now)
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

// MaintainShared 仅供独占运维命令使用。退役保留主体及审计，移除密码和绑定，不影响 RP 本身。
func MaintainShared(ctx context.Context, s *storage.Store, h *Hasher, admin, name, password string, retire bool) error {
	var encoded string
	if !retire {
		if h == nil || ValidatePassword(password) != nil {
			return ErrInvalidInput
		}
		var err error
		encoded, err = h.HashContext(ctx, password)
		if err != nil {
			return err
		}
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		actor, err := siteOwner(ctx, tx, admin)
		if err != nil {
			return err
		}
		var id int64
		if err := tx.QueryRow(ctx, "SELECT id FROM users WHERE username_key=?", name).Scan(&id); err != nil {
			return err
		}
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		u, err := UserByID(ctx, tx, id)
		if err != nil {
			return err
		}
		var eligible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users u JOIN account_policies a ON a.user_id=u.id JOIN user_passwords p ON p.user_id=u.id WHERE u.id=? AND u.status IN ('active','disabled') AND `+sharedLoginPolicy+")", id).Scan(&eligible); err != nil {
			return err
		}
		if !eligible || u.Username != name {
			return ErrForbidden
		}
		now := time.Now().Unix()
		op := "shared_rotate"
		if retire {
			op = "shared_retire"
			for _, q := range []string{"UPDATE users SET status='disabled' WHERE id=?", "DELETE FROM user_passwords WHERE user_id=?", "DELETE FROM account_allowed_clients WHERE user_id=?"} {
				if _, err := tx.Exec(ctx, q, id); err != nil {
					return err
				}
			}
		} else if _, err := tx.Exec(ctx, "UPDATE user_passwords SET encoded_hash=?,changed_at=? WHERE user_id=?", encoded, now, id); err != nil {
			return err
		}
		if err := bumpSecurityVersion(ctx, tx, id); err != nil {
			return err
		}
		return auditManagement(ctx, tx, actor, u.Subject, op, "本地独占维护共享账号", now)
	})
}
