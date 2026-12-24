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

// Application 是接入申请及审批后的应用记录，站点自有应用的管理权随管理员角色交接。
type Application struct {
	ID, Title, Domain, Privacy, Redirect, Logout, Stage, Proof, Reason string
	EmailRecipient, EmailContact, EmailPurpose                         string
	Owner, Revision, Deadline                                          int64
	Offline, Introspect, Own, SiteOwned                                bool
}
type FieldError string

func (f FieldError) Error() string { return string(f) }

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
 a.app_id IS NOT NULL,COALESCE(o.email_recipient,''),COALESCE(o.email_contact,''),COALESCE(o.email_purpose,'')
 FROM portal_apps p LEFT JOIN site_owned_apps a ON a.app_id=p.app_id LEFT JOIN op_clients o ON o.client_id=p.app_id`

func scanApp(row interface{ Scan(...any) error }) (Application, error) {
	var a Application
	err := row.Scan(&a.ID, &a.Owner, &a.Revision, &a.Title, &a.Domain, &a.Privacy, &a.Redirect, &a.Logout, &a.Offline, &a.Introspect, &a.Stage, &a.Proof, &a.Deadline, &a.Reason, &a.SiteOwned, &a.EmailRecipient, &a.EmailContact, &a.EmailPurpose)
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

// ManagedAppsPageSize 限制一次读取与渲染的应用数量，额外读取一条判断是否有下一页。
const ManagedAppsPageSize = 30

// ApplicationQuery 只接受预定义状态和字面子串，查询不得改变调用者可见范围。
type ApplicationQuery struct {
	Search, Stage string
	Offset        int
}

// ApplicationStages 返回列表允许筛选的状态。普通开发者的未送审草稿不向管理员公开。
func ApplicationStages(admin bool) []string {
	stages := []string{"dns", "review", "returned", "rejected", "unclaimed", "active", "owner_paused", "admin_paused", "deleted"}
	if !admin {
		stages = append([]string{"draft", "withdrawn"}, stages...)
	}
	return stages
}

// Apps 普通开发者只读自己的申请，管理名单优先展示待审，按编号稳定分页。
func (o Operator) Apps(ctx context.Context, s *storage.Store, admin bool, filter ApplicationQuery) ([]Application, error) {
	filter.Search = strings.TrimSpace(filter.Search)
	if filter.Offset < 0 || filter.Offset > 100000000 || !utf8.ValidString(filter.Search) || utf8.RuneCountInString(filter.Search) > 253 ||
		filter.Stage != "" && !slices.Contains(ApplicationStages(admin), filter.Stage) {
		return nil, ErrInvalidInput
	}
	return managementList(ctx, s, o, admin, func(tx *storage.Store, p factorProof) ([]Application, error) {
		q := appSelect
		var args []any
		if !admin {
			q += " WHERE p.owner_id=? AND a.app_id IS NULL"
			args = append(args, p.id)
		} else {
			q += " WHERE (a.app_id IS NOT NULL OR p.stage NOT IN ('draft','dns','withdrawn'))"
		}
		if filter.Stage != "" {
			q += " AND p.stage=?"
			args = append(args, filter.Stage)
		}
		if filter.Search != "" {
			// INSTR 按字面子串搜索，无 LIKE 通配符。MySQL 显式使用二进制排序规则，
			// 使标题区分大小写和重音；域名与编号使用规范化的小写形式。
			title, domain, id := "p.title", "p.domain", "p.app_id"
			if tx.Driver() == storage.DriverMySQL {
				title += " COLLATE utf8mb4_bin"
				domain += " COLLATE utf8mb4_bin"
				id += " COLLATE utf8mb4_bin"
			}
			q += " AND (INSTR(" + title + ",?)>0 OR INSTR(" + domain + ",?)>0 OR INSTR(" + id + ",?)>0)"
			args = append(args, filter.Search, lowerASCII(filter.Search), lowerASCII(filter.Search))
		}
		if admin {
			q += " ORDER BY CASE WHEN p.stage='review' AND a.app_id IS NULL THEN 0 ELSE 1 END,p.app_id"
		} else {
			q += " ORDER BY p.app_id"
		}
		args = append(args, ManagedAppsPageSize+1, filter.Offset)
		rows, err := tx.Query(ctx, q+" LIMIT ? OFFSET ?", args...)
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
	})
}

type TXTLookup func(context.Context, string) ([]string, error)

// checkApplicationQuota 在管理写事务内核对个人门户的待办和有效记录配额。
// 历史申请及站点自有应用不占个人额度；退回或撤回的申请重新进入待办时须再次核对。
func checkApplicationQuota(ctx context.Context, tx *storage.Store, owner int64) error {
	var pending, active int
	err := tx.QueryRow(ctx, `SELECT COUNT(CASE WHEN p.stage IN ('draft','dns','review') THEN 1 END), COUNT(*)
 FROM portal_apps p WHERE p.owner_id=? AND p.stage NOT IN ('deleted','rejected','returned','withdrawn')
 AND NOT EXISTS (SELECT 1 FROM site_owned_apps a WHERE a.app_id=p.app_id)`, owner).Scan(&pending, &active)
	if err != nil {
		return err
	}
	if pending >= 10 {
		return FieldError("待处理应用数量已达上限")
	}
	if active >= 50 {
		return FieldError("有效应用及待处理申请数量已达上限")
	}
	return nil
}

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
			if err := checkApplicationQuota(ctx, tx, p.id); err != nil {
				return err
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
				if err := checkApplicationQuota(ctx, tx, p.id); err != nil {
					return err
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
			if err := releaseExpiredReview(ctx, tx, a.Domain, now); err != nil {
				return err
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
				if a.Owner == p.id {
					reason = "管理员审批本人申请"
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
		case "email_scope":
			if !admin {
				return ErrForbidden
			}
			if a.Stage != "active" {
				return ErrInvalidState
			}
			if err := updateEmailScope(ctx, tx, a, in); err != nil {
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

// 新申请争用同一域名时，在管理事务内退回已过期的申请。已批准或暂停的应用继续保留域名。
func releaseExpiredReview(ctx context.Context, tx *storage.Store, domain string, now int64) error {
	_, err := tx.Exec(ctx, "UPDATE portal_apps SET stage='returned',reason='域名证明已过期，请重新验证',reserved_domain=NULL,deadline=0,revision=revision+1 WHERE reserved_domain=? AND stage='review' AND deadline<=?", domain, now)
	return err
}
