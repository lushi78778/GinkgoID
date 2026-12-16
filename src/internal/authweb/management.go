package authweb

import (
	"net/http"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

type managementPage struct {
	Portal, Restricted bool
	Apps               []identity.Application
	Users              []identity.ManagedUser
	Path, Secret       string
	NextOffset         int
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
	if r.Method == "GET" || path == "/admin/users" && op == "page" {
		if path == "/admin/users" {
			offset := 0
			if op == "page" {
				n, err := strconv.Atoi(f("offset"))
				if err != nil || n < 0 || n > 100000000 {
					return identity.ErrInvalidInput
				}
				offset = n
			}
			users, err := o.Users(ctx, a.st, offset)
			if err != nil {
				return err
			}
			p.Users = users
			p.Screen = "users"
			if len(users) == 50 {
				p.NextOffset = offset + 50
			}
			return nil
		}
		apps, err := o.Apps(ctx, a.st, admin)
		if err != nil {
			return err
		}
		p.Apps = apps
		p.Admin = admin
		p.Screen = "apps"
		return nil
	}
	rev, err := strconv.ParseInt(f("revision"), 10, 64)
	if err != nil || rev < 0 {
		return identity.ErrInvalidInput
	}
	if path == "/admin/users" {
		err = o.ManageUser(ctx, a.st, f("subject"), rev, op, f("reason"), f("client"))
	} else {
		in := identity.Application{ID: f("id"), Revision: rev, Title: f("title"), Domain: f("domain"), Privacy: f("privacy"), Redirect: f("redirect"), Logout: f("logout"), Offline: f("offline") == "on", Introspect: f("introspect") == "on", Reason: f("reason")}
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
		case "pause", "resume", "delete", "paths", "claim", "rotate":
			if (op == "delete" || op == "rotate") && f("confirm") != "on" {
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
