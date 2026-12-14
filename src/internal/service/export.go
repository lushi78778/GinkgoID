package service

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ErrExportLimit 提示管理员缩小筛选范围，绝不静默截断数据。
var ErrExportLimit = errors.New("导出范围超过 500 条")

// Overview 返回有效管理员可以查看的运行指标。
func (s *AccountService) Overview(ctx context.Context, a AdminActor) (out map[string]int, err error) {
	err = s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		if _, _, e := s.rt.verifyAdminInTx(ctx, tx, a, now); e != nil {
			return e
		}
		var e error
		out, e = tx.AccountOverview(ctx, now)
		return e
	})
	return
}

// ExportFile 绑定内存副本及本次生成的审计事件。
type ExportFile struct {
	Data    []byte
	eventID string
}

// ExportData 以当前会话确定主体。生成有限的内存快照并释放事务，再向浏览器发送。
func (s *AccountService) ExportData(ctx context.Context, session, browser, password string, admin bool, q, state string) (*ExportFile, error) {
	rt := s.rt
	sess, u, _, err := rt.sessionState(ctx, rt.root, session, browser, rt.nowUnix(), false, !admin)
	if err != nil {
		return nil, err
	}
	if u.IsDemo || admin && !u.IsAdmin {
		return nil, ErrForbidden
	}
	if len(q) > 320 {
		return nil, ErrInvalidInput
	}
	if err := rt.checkRateLimit(ctx, "data-export", u.Subject, 3, 600); err != nil {
		return nil, err
	}
	if password != "" || !recentPasskey(sess, rt.nowUnix()) {
		auth, err := rt.root.UserAuthByID(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		if err := rt.comparePassword(ctx, auth.PasswordHash, password); err != nil {
			if errors.Is(err, ErrInvalidCredentials) {
				rt.auditDenied(ctx, u.Subject, "export-confirm")
			}
			return nil, err
		}
	}
	var users []model.ManagedAccount
	var files map[string]any
	sub := u.Subject
	if admin {
		sub = ""
	}
	err = rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		active, current, _, err := rt.sessionState(ctx, tx, session, browser, now, false, !admin)
		if err != nil {
			return err
		}
		if password == "" && !recentPasskey(active, now) {
			return ErrInvalidCredentials
		}
		if current.Subject != u.Subject || current.IsDemo {
			return ErrForbidden
		}
		if admin {
			if _, _, err := rt.verifyAdminInTx(ctx, tx, AdminActor{SessionCredential: session, BrowserCredential: browser}, now); err != nil {
				return err
			}
		} else {
			q = ""
			state = ""
		}
		users, err = tx.ManagedAccounts(ctx, strings.TrimSpace(q), state, sub, 0, 501, now)
		if err != nil {
			return err
		}
		if len(users) > 500 {
			return ErrExportLimit
		}
		if admin {
			return nil
		}
		if len(users) != 1 {
			return ErrForbidden
		}
		email, err := tx.UserEmailByUserID(ctx, u.ID)
		if err != nil {
			return err
		}
		activity, err := tx.LoginActivity(ctx, u.ID)
		if err != nil {
			return err
		}
		events, err := tx.LoginEvents(ctx, u.ID, now, now+1, 0, 5001)
		if err != nil {
			return err
		}
		if len(events) > 5000 {
			return ErrExportLimit
		}
		grants, err := tx.ListActiveUserConsents(ctx, u.ID, now)
		if err != nil {
			return err
		}
		applications, err := tx.ListClientApplications(ctx, &u.ID)
		if err != nil {
			return err
		}
		apps := []map[string]string{}
		for _, app := range applications {
			apps = append(apps, map[string]string{"name": app.Name, "domain": app.Domain, "status": app.Status, "purpose": app.Purpose})
		}
		history := []map[string]any{}
		for v, key := range rt.opts.PrivacyKeys.Keys {
			events, err := tx.ConsentHistory(ctx, v, model.DerivePrivacyMAC(key, purposeConsentSubject, current.PrivacySubject))
			if err != nil {
				return err
			}
			history = append(history, events...)
		}
		a := users[0]
		files = map[string]any{
			"account.json":      map[string]any{"sub": a.Subject, "username": a.Username, "email": email.Address, "created": a.Created, "exported": now, "closure_due": current.ClosureDue},
			"security.json":     map[string]any{"totp": a.TOTP, "passkeys": a.Passkeys, "recovery_count": a.Recovery, "protected": a.Protected},
			"login_events.json": events, "login_activity.json": activity, "authorized_apps.json": grants, "developer_applications.json": apps, "consent_history.json": history,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if admin {
		buf.WriteString("\xef\xbb\xbf")
		w := csv.NewWriter(&buf)
		if err := w.Write([]string{"账号编号", "用户名", "脱敏邮箱", "管理员", "演示", "已禁用", "注销中", "受保护", "注册时间", "最近登录", "TOTP", "通行密钥"}); err != nil {
			return nil, err
		}
		for _, r := range users {
			b := strconv.FormatBool
			if err := w.Write([]string{"'" + r.Subject, csvText(r.Username), csvText(r.Email), b(r.Admin), b(r.Demo), b(r.Disabled), b(r.Closing), b(r.Protected), exportTime(r.Created), exportTime(r.LastLogin), b(r.TOTP), strconv.FormatInt(r.Passkeys, 10)}); err != nil {
				return nil, err
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return nil, err
		}
	} else {
		z := zip.NewWriter(&buf)
		note, err := z.Create("README.txt")
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintln(note, "GinkgoID 个人数据副本。时间为 Unix 秒。登录活动仅保留最近两次，授权与申请为摘要。请妥善保管。"); err != nil {
			return nil, err
		}
		for name, data := range files {
			w, err := z.Create(name)
			if err != nil {
				return nil, err
			}
			if err = json.NewEncoder(w).Encode(data); err != nil {
				return nil, err
			}
		}
		if err := z.Close(); err != nil {
			return nil, err
		}
	}
	id, err := rt.randBase64URL(24)
	if err != nil {
		return nil, err
	}
	err = rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		active, current, _, err := rt.sessionState(ctx, tx, session, browser, now, false, !admin)
		if err != nil {
			return err
		}
		if password == "" && !recentPasskey(active, now) {
			return ErrInvalidCredentials
		}
		if current.IsDemo || current.Subject != u.Subject || admin && !current.IsAdmin {
			return ErrForbidden
		}
		action := "personal-archive"
		if admin {
			action = "account-csv"
		}
		return tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: u.Subject, Target: sub, Action: action, Reason: fmt.Sprintf("生成 %d 条账号记录", len(users)), At: now})
	})
	if err != nil {
		return nil, err
	}
	return &ExportFile{Data: buf.Bytes(), eventID: id}, nil
}

func csvText(v string) string {
	if strings.HasPrefix(v, "\t") || strings.HasPrefix(v, "\r") || strings.HasPrefix(v, "\n") || strings.IndexAny(strings.TrimSpace(v), "=+-@") == 0 {
		return "'" + v
	}
	return v
}
func exportTime(t int64) string {
	if t == 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format(time.RFC3339)
}

// FinishExport 即使连接中断也给审计写入短暂的独立期限。写出成功不代表用户已保存。
func (s *AccountService) FinishExport(ctx context.Context, file *ExportFile, complete bool) error {
	if file == nil || file.eventID == "" {
		return ErrInvalidInput
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return s.rt.root.SetExportResult(auditCtx, file.eventID, complete)
}
