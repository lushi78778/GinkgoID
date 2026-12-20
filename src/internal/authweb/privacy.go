package authweb

import (
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

// 票据与当前会话和用途绑定。注销成功后原会话失效，后续核对只接受专用票据。
func (a *handler) privacy(w http.ResponseWriter, r *http.Request, p *page, o identity.Operator) error {
	ctx := r.Context()
	switch r.URL.Path {
	case "/account/privacy":
		id, err := identity.SessionUser(ctx, a.st, o.Token, o.Browser, time.Now().Unix())
		if err != nil {
			return err
		}
		policy, err := identity.PolicyOf(ctx, a.st, id)
		if err != nil {
			return err
		}
		admin, err := identity.HasRole(ctx, a.st, id, identity.RoleAdmin)
		if err != nil {
			return err
		}
		if !policy.CanEditIdentity {
			return identity.ErrForbidden
		}
		lastAdmin := false
		if admin {
			ready, err := identity.HasAdminSuccessor(ctx, a.st, id, time.Now().Unix())
			if err != nil {
				return err
			}
			lastAdmin = !ready
		}
		p.Screen = "privacy"
		p.Admin = lastAdmin
		p.ExportAllowed = policy.CanExportData
		if policy.CanCloseAccount && !lastAdmin {
			p.Receipt = base64.RawURLEncoding.EncodeToString(a.mac("closure", o.Token, o.Browser))
		}
	case "/account/close":
		if r.Method != "POST" || r.PostForm.Get("confirm") != "on" {
			return identity.ErrInvalidInput
		}
		ticket := base64.RawURLEncoding.EncodeToString(a.mac("closure", o.Token, o.Browser))
		_, err := o.RequestClosure(ctx, a.st, ticket, a.cfg.PrivacyPolicyVersion)
		if err != nil {
			return err
		}
		put(w, sessionCookie, "", -1)
		put(w, "__Host-gid2-closure", ticket, 15*86400)
		redirect(w, r, "/closure")
	case "/closure":
		if err := a.admitPage(r); err != nil {
			return err
		}
		p.Screen = "closure"
		key := read(r, "__Host-gid2-closure")
		if r.Method == "POST" {
			key = r.PostForm.Get("ticket")
		}
		if key == "" {
			return nil
		}
		due, err := identity.ClosureDeadline(ctx, a.st, key)
		if err != nil {
			return err
		}
		p.Receipt = key
		p.Deadline = time.Unix(due, 0).UTC().Format(time.RFC3339)
	case "/closure/cancel":
		if err := a.admitPage(r); err != nil {
			return err
		}
		if r.Method != "POST" || r.PostForm.Get("confirm") != "on" {
			return identity.ErrInvalidInput
		}
		if err := identity.CancelClosure(ctx, a.st, r.PostForm.Get("ticket")); err != nil {
			return err
		}
		put(w, "__Host-gid2-closure", "", -1)
		redirect(w, r, "/login")
	case "/account/download", "/admin/download":
		if r.Method != "POST" {
			return identity.ErrInvalidInput
		}
		admin := r.URL.Path == "/admin/download"
		if admin && r.PostForm.Get("confirm") != "on" {
			return identity.ErrInvalidInput
		}
		started := false
		err := o.Download(ctx, a.st, admin, func(data []byte) error {
			return writeDownload(w, data, admin, time.Minute, &started)
		})
		if started && err != nil {
			slog.Warn("导出发送中断或结果审计未确认")
			return nil
		}
		return err
	}
	return nil
}

// 单独设置发送期限，避免生成耗时挤占下载时间。写入开始后不可再渲染错误页。
func writeDownload(w http.ResponseWriter, data []byte, admin bool, timeout time.Duration, started *bool) error {
	ctl := http.NewResponseController(w)
	if err := ctl.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	*started = true
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="account.zip"`)
	if admin {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="users.csv"`)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return ctl.Flush()
}
