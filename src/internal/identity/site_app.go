package identity

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// siteOwner 仅供持有独占实例锁的运维命令使用。在线申请人与审核人仍须分离。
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
	err := st.WithTx(ctx, func(tx *storage.Store) error {
		id, err := siteOwner(ctx, tx, owner)
		if err != nil {
			return err
		}
		a.Owner = id
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM portal_apps WHERE domain=? AND stage NOT IN ('rejected','deleted','withdrawn','returned'))", a.Domain).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return FieldError("该域名已有申请")
		}
		_, err = tx.Exec(ctx, `INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason) VALUES(?,?,1,?,?,?,?,?,?,?,'dns',?,?,'')`, a.ID, id, a.Title, a.Domain, a.Privacy, a.Redirect, a.Logout, a.Offline, a.Introspect, a.Proof, a.Deadline)
		if err != nil {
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
	if a.Stage != "dns" || a.Deadline <= time.Now().Unix() {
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
	var subject [16]byte
	if _, err := rand.Read(subject[:]); err != nil {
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
		if current.Owner != actor || current != a || current.Deadline <= now {
			return ErrInvalidState
		}
		if _, err := tx.Exec(ctx, "INSERT INTO clients(client_id,secret_digest,status,created_at) VALUES(?,?,'active',?)", a.ID, digest[:], now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO op_clients(client_id,redirect_uri,logout_uri,offline,introspection) VALUES(?,?,?,?,?)", a.ID, a.Redirect, a.Logout, a.Offline, a.Introspect); err != nil {
			return err
		}
		res, err := tx.Exec(ctx, "UPDATE portal_apps SET stage='active',revision=revision+1,reserved_domain=domain,proof='',deadline=0 WHERE app_id=? AND revision=?", a.ID, a.Revision)
		if err != nil {
			return err
		}
		if err = requireOne(res.RowsAffected()); err != nil {
			return err
		}
		ins, err := tx.Exec(ctx, "INSERT INTO users(subject,username,username_key,status,created_at) VALUES(?,?,?,'active',?)", subject[:], name, name, now)
		if err != nil {
			return err
		}
		id, err := ins.LastInsertId()
		if err != nil {
			return err
		}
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
		return auditManagement(ctx, tx, actor, base64.RawURLEncoding.EncodeToString(subject[:]), "site_shared", "本地创建仅允许指定应用的共享演示账号", now)
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}
