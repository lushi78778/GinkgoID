package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// Operator 仅从浏览器 Cookie 构造，角色与账号编号必须在服务端重新查询。
type Operator struct{ Token, Browser string }

func (Operator) String() string   { return "<redacted>" }
func (Operator) GoString() string { return "<redacted>" }

type Application struct {
	ID, Title, Domain, Privacy, Redirect, Logout, Stage, Proof, Reason string
	Owner, Revision, Deadline                                          int64
	Offline, Introspect, Own, SiteOwned                                bool
}
type FieldError string

func (f FieldError) Error() string { return string(f) }

func (o Operator) actor(ctx context.Context, s *storage.Store, admin, strong bool) (factorProof, error) {
	now := time.Now().Unix()
	p, err := proof(ctx, s, o.Token, o.Browser, now)
	if err != nil {
		return p, err
	}
	if p.first || strong && (p.method != "verified" || now-p.issued >= 300) {
		return p, ErrForbidden
	}
	if admin {
		ok, err := IsUsableAdmin(ctx, s, p.id)
		if err != nil {
			return p, err
		}
		if !ok {
			return p, ErrForbidden
		}
	}
	return p, editable(ctx, s, p.id)
}

// 所有管理写操作先过滤无效会话，再统一按管理锁、账号锁的顺序复核。
func (o Operator) write(ctx context.Context, s *storage.Store, admin, strong bool, fn func(*storage.Store, factorProof, int64) error) error {
	pre, err := o.actor(ctx, s, admin, strong)
	if err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		if err := tx.LockUser(ctx, pre.id); err != nil {
			return err
		}
		p, err := o.actor(ctx, tx, admin, strong)
		if err != nil {
			return err
		}
		if p.id != pre.id {
			return ErrForbidden
		}
		return fn(tx, p, time.Now().Unix())
	})
}
func auditManagement(ctx context.Context, tx *storage.Store, id int64, target, op, reason string, now int64) error {
	event := digestKey(NewBrowserToken())
	_, err := tx.Exec(ctx, "INSERT INTO management_events(event_id,actor_id,target,operation,reason,happened_at) VALUES(?,?,?,?,?,?)", event[:], id, target, op, reason, now)
	return err
}

func (a *Application) validate() error {
	a.Title = strings.TrimSpace(a.Title)
	if a.Title == "" || !utf8.ValidString(a.Title) || utf8.RuneCountInString(a.Title) > 100 {
		return FieldError("应用名称须为 1 至 100 个字符")
	}
	domain, err := model.NormalizeDNSName(a.Domain)
	if err != nil || len(domain) > 243 {
		return FieldError("请输入有效域名，不含协议和端口")
	}
	a.Domain = domain
	for _, v := range []struct{ name, uri string }{{"隐私链接", a.Privacy}, {"登录回调", a.Redirect}, {"退出回调", a.Logout}} {
		u, err := url.Parse(v.uri)
		if err != nil || model.ValidateRedirectURI(v.uri) != nil || !strings.EqualFold(u.Host, domain) {
			return FieldError(v.name + "须使用 HTTPS 且主机与所填域名一致")
		}
	}
	return nil
}

const appSelect = `SELECT p.app_id,p.owner_id,p.revision,p.title,p.domain,p.privacy_uri,p.redirect_uri,p.logout_uri,p.offline,p.introspect,p.stage,p.proof,p.deadline,p.reason,
 a.app_id IS NOT NULL FROM portal_apps p LEFT JOIN site_owned_apps a ON a.app_id=p.app_id`

func scanApp(row interface{ Scan(...any) error }) (Application, error) {
	var a Application
	err := row.Scan(&a.ID, &a.Owner, &a.Revision, &a.Title, &a.Domain, &a.Privacy, &a.Redirect, &a.Logout, &a.Offline, &a.Introspect, &a.Stage, &a.Proof, &a.Deadline, &a.Reason, &a.SiteOwned)
	if storage.IsNoRows(err) {
		return a, ErrNotFound
	}
	return a, storage.Classify(err)
}
func loadApp(ctx context.Context, s *storage.Store, id string) (Application, error) {
	a, err := scanApp(s.QueryRow(ctx, appSelect+" WHERE p.app_id=?", id))
	if err == nil && a.ID != id {
		return a, ErrNotFound
	}
	return a, err
}

// Apps 普通开发者只读自己的申请，管理列表不包含任何客户端秘密。
func (o Operator) Apps(ctx context.Context, s *storage.Store, admin bool) ([]Application, error) {
	p, err := o.actor(ctx, s, admin, false)
	if err != nil {
		return nil, err
	}
	q := appSelect
	var args []any
	if !admin {
		q += " WHERE p.owner_id=? AND a.app_id IS NULL"
		args = append(args, p.id)
	} else {
		q += " WHERE a.app_id IS NOT NULL OR p.stage NOT IN ('draft','dns','withdrawn')"
	}
	rows, err := s.Query(ctx, q+" ORDER BY p.app_id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Application
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		a.Own = a.Owner == p.id
		out = append(out, a)
	}
	return out, rows.Err()
}

type TXTLookup func(context.Context, string) ([]string, error)

// Apply 申请与审核只能按当前修订推进。DNS 查询不占用数据库连接或写锁。
func (o Operator) Apply(ctx context.Context, s *storage.Store, in Application, op string, lookup TXTLookup) (string, error) {
	review := op == "approve" || op == "return" || op == "reject"
	if op == "save" {
		if err := in.validate(); err != nil {
			return "", err
		}
	}
	if op == "verify" {
		p, err := o.actor(ctx, s, false, false)
		if err != nil {
			return "", err
		}
		a, err := loadApp(ctx, s, in.ID)
		if err != nil {
			return "", err
		}
		now := time.Now().Unix()
		if a.SiteOwned || a.Owner != p.id || a.Stage != "dns" || a.Revision != in.Revision || a.Deadline <= now || lookup == nil {
			return "", ErrInvalidState
		}
		if err := s.WithTx(ctx, func(tx *storage.Store) error {
			return reserveBudget(ctx, tx, "portal-dns", digestKey(strconv.FormatInt(p.id, 10)), 10, 600, now)
		}); err != nil {
			return "", err
		}
		check, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		records, err := lookup(check, "_ginkgoid."+a.Domain+".")
		if err != nil || !slices.Contains(records, "ginkgoid="+a.Proof) {
			return "", FieldError("未找到匹配的 DNS TXT 记录，请检查并等待解析生效")
		}
	}
	id := in.ID
	err := o.write(ctx, s, review, review, func(tx *storage.Store, p factorProof, now int64) error {
		if op == "save" && id == "" {
			if err := reserveBudget(ctx, tx, "portal-new", digestKey(strconv.FormatInt(p.id, 10)), 10, 600, now); err != nil {
				return err
			}
			var pending, totalApps int
			if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM portal_apps WHERE owner_id=? AND stage IN ('draft','dns','review')", p.id).Scan(&pending); err != nil {
				return err
			}
			if pending >= 10 {
				return FieldError("待处理应用数量已达上限")
			}
			if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM portal_apps WHERE owner_id=?", p.id).Scan(&totalApps); err != nil {
				return err
			}
			if totalApps >= 50 {
				return FieldError("应用申请记录总数已达上限")
			}
			var raw [16]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return err
			}
			id = hex.EncodeToString(raw[:])
			_, err := tx.Exec(ctx, `INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason) VALUES(?,?,1,?,?,?,?,?,?,?,'draft','',0,'')`, id, p.id, in.Title, in.Domain, in.Privacy, in.Redirect, in.Logout, in.Offline, in.Introspect)
			return err
		}
		a, err := loadApp(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.Revision != in.Revision {
			return ErrInvalidState
		}
		if a.SiteOwned || (!review && a.Owner != p.id) {
			return ErrForbidden
		}
		var reserved any
		proof := ""
		deadline := int64(0)
		reason := ""
		switch op {
		case "save", "submit":
			if !slices.Contains([]string{"draft", "returned", "withdrawn", "dns"}, a.Stage) {
				return ErrInvalidState
			}
			if a.Stage == "returned" || a.Stage == "withdrawn" {
				var pending int
				if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM portal_apps WHERE owner_id=? AND stage IN ('draft','dns','review')", p.id).Scan(&pending); err != nil {
					return err
				}
				if pending >= 10 {
					return FieldError("待处理应用数量已达上限")
				}
			}
			if op == "save" {
				a = in
				a.Stage = "draft"
			} else {
				if err := a.validate(); err != nil {
					return err
				}
				a.Stage = "dns"
				proof = NewBrowserToken()
				deadline = now + 86400
			}
		case "verify":
			if a.Stage != "dns" || a.Deadline <= now {
				return ErrInvalidState
			}
			a.Stage = "review"
			reserved = a.Domain
			deadline = a.Deadline
		case "withdraw":
			if a.Stage != "review" && a.Stage != "dns" {
				return ErrInvalidState
			}
			a.Stage = "withdrawn"
		case "approve", "return", "reject":
			if a.Stage != "review" {
				return ErrInvalidState
			}
			if op == "approve" {
				if a.Deadline <= now {
					return FieldError("域名证明已过期，请退回重新验证")
				}
				if err := a.validate(); err != nil {
					return err
				}
				if err := editable(ctx, tx, a.Owner); err != nil {
					return err
				}
				a.Stage = "unclaimed"
				reserved = a.Domain
				// 未领取前保持暂停，随机占位摘要没有可用的明文。
				if err := registerClient(ctx, tx, a, digestKey(NewBrowserToken()), "paused", now); err != nil {
					return err
				}
			} else {
				reason = strings.TrimSpace(in.Reason)
				if reason == "" || utf8.RuneCountInString(reason) > 500 {
					return FieldError("请填写退回或拒绝原因")
				}
				a.Stage = "returned"
				if op == "reject" {
					a.Stage = "rejected"
				}
			}
		default:
			return ErrInvalidInput
		}
		res, err := tx.Exec(ctx, `UPDATE portal_apps SET revision=revision+1,title=?,domain=?,reserved_domain=?,privacy_uri=?,redirect_uri=?,logout_uri=?,offline=?,introspect=?,stage=?,proof=?,deadline=?,reason=? WHERE app_id=? AND revision=?`, a.Title, a.Domain, reserved, a.Privacy, a.Redirect, a.Logout, a.Offline, a.Introspect, a.Stage, proof, deadline, reason, id, in.Revision)
		if errors.Is(err, storage.ErrConflict) {
			return FieldError("域名已被其他申请占用")
		}
		if err != nil {
			return err
		}
		if err = requireOne(res.RowsAffected()); err != nil {
			return err
		}
		return auditManagement(ctx, tx, p.id, id, op, reason, now)
	})
	return id, err
}

// 在线审批和离线自有应用登记使用相同的客户端写入约束。
func registerClient(ctx context.Context, tx *storage.Store, a Application, digest [32]byte, status string, now int64) error {
	if _, err := tx.Exec(ctx, "INSERT INTO clients(client_id,secret_digest,status,created_at) VALUES(?,?,?,?)", a.ID, digest[:], status, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "INSERT INTO op_clients(client_id,redirect_uri,logout_uri,offline,introspection) VALUES(?,?,?,?,?)", a.ID, a.Redirect, a.Logout, a.Offline, a.Introspect)
	return err
}

// ManageClient 只有成功提交的领取或轮换才返回明文。无可预取的 GET 领取句柄。
func (o Operator) ManageClient(ctx context.Context, s *storage.Store, in Application, op string, admin bool) (string, error) {
	secret := ""
	err := o.write(ctx, s, admin, true, func(tx *storage.Store, p factorProof, now int64) error {
		a, err := loadApp(ctx, tx, in.ID)
		if err != nil {
			return err
		}
		if a.Revision != in.Revision {
			return ErrInvalidState
		}
		// 站点自有客户端跟随当前管理角色。登记人降级后不再拥有个人管理权限。
		if !admin && (a.SiteOwned || a.Owner != p.id || a.Stage == "admin_paused") {
			return ErrForbidden
		}
		if err := tx.LockClient(ctx, a.ID); err != nil {
			return err
		}
		status := "active"
		switch op {
		case "claim", "rotate", "rotate_revoke":
			if admin != a.SiteOwned || op == "claim" && (a.SiteOwned || a.Stage != "unclaimed") || op != "claim" && a.Stage != "active" {
				return ErrInvalidState
			}
			for bucket, key := range map[string][32]byte{"secret-session": p.token, "secret-user": digestKey(strconv.FormatInt(p.id, 10))} {
				if err := reserveBudget(ctx, tx, bucket, key, 5, 600, now); err != nil {
					return err
				}
			}
			secret = NewBrowserToken()
			digest := digestKey(secret)
			if _, err := tx.Exec(ctx, "UPDATE clients SET secret_digest=? WHERE client_id=?", digest[:], a.ID); err != nil {
				return err
			}
			a.Stage = "active"
		case "paths":
			if a.Stage != "active" {
				return ErrInvalidState
			}
			a.Redirect, a.Logout = in.Redirect, in.Logout
			if err := a.validate(); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE op_clients SET redirect_uri=?,logout_uri=? WHERE client_id=?", a.Redirect, a.Logout, a.ID); err != nil {
				return err
			}
		case "notice":
			if admin != a.SiteOwned || a.Stage != "active" {
				return ErrInvalidState
			}
			a.Privacy = in.Privacy
			if err := a.validate(); err != nil {
				return err
			}
			// 正文可以在同一个链接更新。显式发布修订使旧授权不能继续生效。
			if _, err := tx.Exec(ctx, "UPDATE op_clients SET notice_revision=notice_revision+1 WHERE client_id=?", a.ID); err != nil {
				return err
			}
		case "pause":
			if a.Stage != "active" && !(admin && a.Stage == "owner_paused") {
				return ErrInvalidState
			}
			status = "paused"
			a.Stage = "owner_paused"
			if admin {
				a.Stage = "admin_paused"
			}
		case "resume":
			if a.Stage != "owner_paused" && a.Stage != "admin_paused" {
				return ErrInvalidState
			}
			a.Stage = "active"
		case "delete":
			if !slices.Contains([]string{"active", "owner_paused", "admin_paused", "unclaimed"}, a.Stage) {
				return ErrInvalidState
			}
			status = "deleted"
			a.Stage = "deleted"
		default:
			return ErrInvalidInput
		}
		if _, err := tx.Exec(ctx, "UPDATE clients SET status=? WHERE client_id=?", status, a.ID); err != nil {
			return err
		}
		if slices.Contains([]string{"pause", "delete", "paths", "notice", "rotate_revoke"}, op) {
			if _, err := tx.Exec(ctx, "DELETE FROM op_consents WHERE client_id=?", a.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE op_grants SET
 expires_at=CASE WHEN phase='pending' THEN expires_at ELSE 0 END,
 phase=CASE WHEN phase='pending' THEN 'denied' ELSE 'revoked' END
 WHERE client_id=? AND phase IN ('pending','code','issued')`, a.ID); err != nil {
				return err
			}
		}
		res, err := tx.Exec(ctx, "UPDATE portal_apps SET stage=?,revision=revision+1,privacy_uri=?,redirect_uri=?,logout_uri=?,reserved_domain=CASE WHEN ?='deleted' THEN NULL ELSE domain END WHERE app_id=? AND revision=?", a.Stage, a.Privacy, a.Redirect, a.Logout, a.Stage, a.ID, a.Revision)
		if err != nil {
			return err
		}
		if err = requireOne(res.RowsAffected()); err != nil {
			return err
		}
		return auditManagement(ctx, tx, p.id, a.ID, op, "", now)
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}
