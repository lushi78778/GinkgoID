package identity

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"strconv"
	"strings"
	"sync"
	"time"
)

const exportLimit = 8 << 20

var downloads = struct {
	sync.Mutex
	busy map[int64]bool
}{busy: map[int64]bool{}}

type exportPart struct{ name, query string }

var personalParts = []exportPart{
	{"account", "SELECT username,address,verified_at,created_at FROM users JOIN user_emails ON user_id=id WHERE id=?"},
	{"methods", "SELECT EXISTS(SELECT 1 FROM user_passwords WHERE user_id=u.id) AS password_set,EXISTS(SELECT 1 FROM login_totp WHERE user_id=u.id) AS totp_set,(SELECT COUNT(*) FROM login_passkeys WHERE user_id=u.id) AS passkeys FROM users u WHERE id=?"},
	{"external", "SELECT provider,bound_at FROM external_links WHERE user_id=?"},
	{"agreements", "SELECT terms_version,privacy_version,accepted_at FROM signup_agreements WHERE user_id=?"},
	{"applications", "SELECT p.title,p.domain,p.stage FROM portal_apps p WHERE p.owner_id=? AND NOT EXISTS(SELECT 1 FROM site_owned_apps a WHERE a.app_id=p.app_id)"},
	{"consents", "SELECT client_id,scope,policy_version,accepted_at FROM op_consents WHERE user_id=?"},
	{"grants", "SELECT client_id,scope,phase,COALESCE(consent_at,0) AS consent_at,expires_at FROM op_grants WHERE user_id=? AND phase IN ('code','issued')"},
	{"security", "SELECT kind,outcome,created_at FROM privacy_events WHERE user_id=?"},
}

// exportCSV 只接受静态字段白名单，禁止通用表转储。所有文件共享未压缩字节预算。
func exportCSV(ctx context.Context, tx *storage.Store, q string, limit int, args ...any) ([]byte, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err = w.Write(cols); err != nil {
		return nil, err
	}
	ptr := make([]any, len(cols))
	row := make([]string, len(cols))
	for i := range row {
		ptr[i] = &row[i]
	}
	for rows.Next() {
		if err = rows.Scan(ptr...); err != nil {
			return nil, err
		}
		for i, v := range row {
			v = strings.TrimSpace(v)
			if v != "" && strings.ContainsAny(v[:1], "=+-@") {
				row[i] = "'" + row[i]
			}
		}
		if err = w.Write(row); err != nil {
			return nil, err
		}
		if buf.Len() > limit {
			return nil, FieldError("导出超过 8 MiB，请缩小范围")
		}
	}
	w.Flush()
	if err = w.Error(); err != nil {
		return nil, err
	}
	if buf.Len() > limit {
		return nil, FieldError("导出超过 8 MiB，请缩小范围")
	}
	return buf.Bytes(), rows.Err()
}

func packageExport(ctx context.Context, s *storage.Store, id int64, admin bool) ([]byte, error) {
	var data [][]byte
	err := s.WithReadTx(ctx, func(tx *storage.Store) error {
		if admin {
			raw, err := exportCSV(ctx, tx, "SELECT username,status,created_at FROM users WHERE status<>'deleted' ORDER BY id", exportLimit)
			data = append(data, raw)
			return err
		}
		left := exportLimit
		for _, part := range personalParts {
			raw, err := exportCSV(ctx, tx, part.query, left, id)
			if err != nil {
				return err
			}
			data = append(data, raw)
			left -= len(raw)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if admin {
		return data[0], nil
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for i, raw := range data {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		w, err := z.Create(personalParts[i].name + ".csv")
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(raw); err != nil {
			return nil, err
		}
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > exportLimit {
		return nil, FieldError("压缩包过大")
	}
	return buf.Bytes(), nil
}

// Download 在生成和发送期间持有配额。提交生成审计前不能调用交付函数。
// 一旦开始写响应，调用方只能记录故障，不能追加错误页。
func (o Operator) Download(parent context.Context, s *storage.Store, admin bool, deliver func([]byte) error) error {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	p, err := o.actor(ctx, s, admin, true)
	if err != nil {
		return err
	}
	check := func(st *storage.Store) error {
		a, err := PolicyOf(ctx, st, p.id)
		if err != nil {
			return err
		}
		if !a.CanExportData {
			return ErrForbidden
		}
		return nil
	}
	if err = check(s); err != nil {
		return err
	}
	downloads.Lock()
	if len(downloads.busy) >= 2 || downloads.busy[p.id] {
		downloads.Unlock()
		return FieldError("导出繁忙，请稍后再试")
	}
	downloads.busy[p.id] = true
	downloads.Unlock()
	defer func() { downloads.Lock(); delete(downloads.busy, p.id); downloads.Unlock() }()
	// 预算按生成尝试计费，打包失败也不返还。交付前仍须重新核对资格。
	if err := s.WithTx(ctx, func(tx *storage.Store) error {
		return reserveBudget(ctx, tx, "privacy-export", digestKey(strconv.FormatInt(p.id, 10)), 3, 600, time.Now().Unix())
	}); err != nil {
		return err
	}
	data, err := packageExport(ctx, s, p.id, admin)
	if err != nil {
		return err
	}
	event := digestKey(NewBrowserToken())
	kind := "personal_export"
	if admin {
		kind = "admin_export"
	}
	err = o.write(ctx, s, admin, true, func(tx *storage.Store, current factorProof, now int64) error {
		if current.id != p.id || current.version != p.version {
			return ErrForbidden
		}
		if err := check(tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO privacy_events VALUES(?,?,?,'generated',?)", event[:], p.id, kind, now)
		return err
	})
	if err != nil {
		return err
	}
	cancel()
	sendErr := deliver(data)
	outcome := "written"
	if sendErr != nil {
		outcome = "interrupted"
	}
	audit, stop := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
	defer stop()
	_, err = s.Exec(audit, "UPDATE privacy_events SET outcome=? WHERE event_id=? AND outcome='generated'", outcome, event[:])
	return errors.Join(sendErr, err)
}
