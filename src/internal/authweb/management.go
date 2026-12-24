package authweb

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

type managementPage struct {
	Portal, Restricted         bool
	Apps, ReviewApps           []applicationCard
	Users                      []identity.ManagedUser
	AuditEvents                []identity.ManagementEvent
	Path, Secret               string
	NextOffset, PreviousOffset int
	HasPrevious                bool
	AppFilter                  identity.ApplicationQuery
	AppStages                  []string
}

func (p *managementPage) setPagination(count, offset, size int) int {
	p.HasPrevious = offset > 0
	p.PreviousOffset = max(0, offset-size)
	p.NextOffset = 0
	if count > size {
		p.NextOffset = offset + size
		return size
	}
	return count
}

func (p *managementPage) setUsers(users []identity.ManagedUser, offset int) {
	p.Users = users[:p.setPagination(len(users), offset, identity.ManagedUsersPageSize)]
}

func localTime(unix int64) string {
	return time.Unix(unix, 0).In(time.FixedZone("UTC+8", 8*60*60)).Format("2006-01-02 15:04")
}

type applicationCard struct {
	identity.Application
	Admin bool
	Path  string
	CSRF  func(string) string
}

// 管理页面只负责分页、分组和展示。列表数据和访问资格由 identity 在同一快照内读取。
func (a *handler) managementList(r *http.Request, p *page, o identity.Operator) error {
	ctx := r.Context()
	switch p.Path {
	case "/admin/audit":
		events, err := o.ManagementEvents(ctx, a.st)
		if err != nil {
			return err
		}
		p.Screen, p.AuditEvents = "audit", events
	case "/admin/users":
		offset := 0
		if r.Method == http.MethodPost {
			n, err := strconv.Atoi(r.PostForm.Get("offset"))
			if err != nil || n < 0 || n > 100000000 {
				return identity.ErrInvalidInput
			}
			offset = n
		}
		users, err := o.Users(ctx, a.st, offset)
		if err != nil {
			return err
		}
		p.setUsers(users, offset)
		p.Screen = "users"
	case "/admin/apps", "/developer":
		admin := p.Path == "/admin/apps"
		filter := identity.ApplicationQuery{}
		if r.Method == http.MethodPost {
			n, err := strconv.Atoi(r.PostForm.Get("offset"))
			if err != nil || n < 0 || n > 100000000 {
				return identity.ErrInvalidInput
			}
			filter = identity.ApplicationQuery{Search: strings.TrimSpace(r.PostForm.Get("search")), Stage: r.PostForm.Get("stage"), Offset: n}
		}
		apps, err := o.Apps(ctx, a.st, admin, filter)
		if err != nil {
			return err
		}
		p.AppFilter, p.AppStages = filter, identity.ApplicationStages(admin)
		apps = apps[:p.setPagination(len(apps), filter.Offset, identity.ManagedAppsPageSize)]
		for _, app := range apps {
			card := applicationCard{Application: app, Admin: admin, Path: p.Path, CSRF: p.CSRF}
			if admin && app.Stage == "review" && !app.SiteOwned {
				p.ReviewApps = append(p.ReviewApps, card)
			} else {
				p.Apps = append(p.Apps, card)
			}
		}
		p.Admin = admin
		p.Screen = "apps"
	default:
		return identity.ErrInvalidInput
	}
	return nil
}

// 管理和开发者路由分别限定动作，不能利用表单字段指定调用者角色。
func (a *handler) management(w http.ResponseWriter, r *http.Request, p *page, o identity.Operator) error {
	path := r.URL.Path
	admin := path == "/admin/apps"
	if path == "/developer" && !a.cfg.PortalEnabled {
		http.NotFound(w, r)
		return nil
	}
	p.Path = path
	p.Screen = "manage-error"
	ctx := r.Context()
	f := r.PostForm.Get
	op := f("op")
	if r.Method == http.MethodGet || op == "page" && (path == "/admin/users" || path == "/admin/apps" || path == "/developer") {
		err := a.managementList(r, p, o)
		if r.Method == http.MethodGet && errors.Is(err, identity.ErrInvalidCredentials) {
			p.Screen = ""
			redirect(w, r, "/login")
			return nil
		}
		return err
	}
	if path == "/admin/audit" {
		w.Header().Set("Allow", "GET")
		http.Error(w, "不支持此方法", http.StatusMethodNotAllowed)
		p.Screen = ""
		return nil
	}
	rev, err := strconv.ParseInt(f("revision"), 10, 64)
	if err != nil || rev < 0 {
		return identity.ErrInvalidInput
	}
	if path == "/admin/users" {
		if op == "historical_approve" && f("confirm") != "on" {
			return identity.FieldError("请确认已独立复核历史身份")
		}
		err = o.ManageUser(ctx, a.st, f("subject"), rev, op, f("reason"), f("client"))
	} else {
		in := identity.Application{ID: f("id"), Revision: rev, Title: f("title"), Domain: f("domain"), Privacy: f("privacy"), Redirect: f("redirect"), Logout: f("logout"), Offline: f("offline") == "on", Introspect: f("introspect") == "on", Reason: f("reason")}
		if op == "email_scope" && f("email_enabled") == "on" {
			in.EmailRecipient, in.EmailContact, in.EmailPurpose = f("email_recipient"), f("email_contact"), f("email_purpose")
			if strings.TrimSpace(in.EmailPurpose) == "" {
				return identity.FieldError("请填写邮箱用途和处理方式")
			}
		}
		switch op {
		case "approve", "return", "reject":
			if !admin {
				return identity.ErrForbidden
			}
			_, err = o.Apply(ctx, a.st, in, op, nil)
		case "save", "submit", "verify", "withdraw":
			if admin {
				return identity.ErrForbidden
			}
			_, err = o.Apply(ctx, a.st, in, op, a.lookupTXT)
		case "pause", "resume", "delete", "paths", "claim", "rotate", "rotate_revoke", "notice", "email_scope":
			if (op == "delete" || op == "rotate" || op == "rotate_revoke" || op == "notice" || op == "email_scope") && f("confirm") != "on" {
				return identity.FieldError("请先勾选确认")
			}
			var secret string
			secret, err = o.ManageClient(ctx, a.st, in, op, admin)
			if err == nil && secret != "" {
				w.Header().Set("Referrer-Policy", "no-referrer")
				p.Secret = secret
				p.Screen = "secret"
				return nil
			}
		default:
			return identity.ErrInvalidInput
		}
	}
	if err != nil {
		return err
	}
	p.Screen = ""
	redirect(w, r, path)
	return nil
}

func (managementPage) EmptyApp() identity.Application { return identity.Application{} }
func stageName(s string) string {
	return map[string]string{"draft": "草稿", "dns": "待验证", "review": "待审核", "returned": "退回修改", "withdrawn": "已撤回", "rejected": "已拒绝", "unclaimed": "待领取", "active": "已启用", "admin_paused": "管理员暂停", "owner_paused": "所有者暂停", "deleted": "已删除"}[s]
}

var managementActionNames = map[string]string{
	"save": "保存接入申请", "submit": "提交接入申请", "verify": "验证域名",
	"approve": "批准接入", "return": "退回修改", "reject": "拒绝接入", "withdraw": "撤回接入申请",
	"claim": "领取客户端密钥", "rotate": "轮换客户端密钥", "paths": "修改回调",
	"rotate_revoke": "轮换密钥并撤销现有授权", "notice": "发布授权说明修订", "email_scope": "审批邮箱共享范围",
	"pause": "暂停应用", "resume": "恢复应用", "delete": "删除应用",
	"disable": "停用账号", "enable": "启用账号", "revoke": "撤销会话",
	"restrict": "限制身份修改", "shared": "设为共享账号", "standard": "解除账号限制",
	"promote": "提升为管理员", "demote": "撤销管理员",
	"historical_approve": "批准历史账号重建", "historical_cancel": "撤销历史复核", "historical_complete": "完成历史账号重建",
	"shared_rotate": "更换共享账号密码", "shared_retire": "退役共享账号",
	"site_submit": "登记站点自有应用", "site_approve": "启用站点自有应用", "site_shared": "创建共享演示账号",
}

func actionName(op string) string {
	if label := managementActionNames[op]; label != "" {
		return label
	}
	return op
}
