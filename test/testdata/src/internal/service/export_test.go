package service

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestDataExports(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	export := func(admin bool) ([]byte, error) {
		return env.svcs.Account.ExportData(ctx, session, browser, "owner-password-123", admin, "", "")
	}
	data, err := export(true)
	if err != nil || !bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) || !bytes.Contains(data, []byte("owner")) {
		t.Fatal("用户清单生成失败", err)
	}
	for _, v := range []string{"=1+1", " +123", "-1", "@SUM", "\tcmd"} {
		if !strings.HasPrefix(csvText(v), "'") {
			t.Fatal("未防护公式")
		}
	}
	data, err = export(false)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) != 7 {
		t.Fatal("个人包不完整", err)
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil || bytes.Contains(b, []byte(session)) || bytes.Contains(b, []byte("owner-password-123")) || bytes.Contains(b, []byte("PasswordHash")) {
			t.Fatal("不应导出凭据", f.Name)
		}
	}
	env.execTestSQL(t, "UPDATE users SET is_admin=0")
	if _, err := export(true); !errors.Is(err, ErrForbidden) {
		t.Fatal("普通用户越权导出", err)
	}
	env.execTestSQL(t, "UPDATE users SET is_demo=1")
	if _, err := export(false); !errors.Is(err, ErrForbidden) {
		t.Fatal("演示账号导出", err)
	}
}
