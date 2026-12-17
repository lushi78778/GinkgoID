package identity

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
	"io"
	"strings"
	"testing"
	"time"
)

func TestExportDelivery(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := newTestStore(t, d)
		now := time.Now().Unix()
		u, _ := bootstrapUsableAdmin(t, s, testHasher(t), "owner", "owner@example.org", now)
		op := Operator{Browser: NewBrowserToken()}
		if err := s.WithTx(ctx, func(tx *storage.Store) error {
			p := factorProof{id: u.ID, browser: digestKey(op.Browser), admin: true}
			if err := tx.QueryRow(ctx, "SELECT security_version FROM users WHERE id=?", u.ID).Scan(&p.version); err != nil {
				return err
			}
			r, err := issueVerifiedSession(ctx, tx, p, now)
			op.Token = r.Token
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := exportCSV(ctx, s, "SELECT username FROM users", 1); err == nil {
			t.Fatal("超限仍交付")
		}
		raw, err := exportCSV(ctx, s, "SELECT ' =1' AS value_text", 256)
		if err != nil || !strings.Contains(string(raw), "' =1") {
			t.Fatal(err)
		}
		if _, err = s.Exec(ctx, "ALTER TABLE privacy_events RENAME TO hidden_events"); err != nil {
			t.Fatal(err)
		}
		if err = op.Download(ctx, s, true, func([]byte) error { t.Error("审计失败仍交付"); return nil }); err == nil {
			t.Fatal("未报告审计失败")
		}
		if _, err = s.Exec(ctx, "ALTER TABLE hidden_events RENAME TO privacy_events"); err != nil {
			t.Fatal(err)
		}
		check := func(kind, want string) {
			var got string
			if err := s.QueryRow(ctx, "SELECT outcome FROM privacy_events WHERE kind=?", kind).Scan(&got); err != nil || want != got {
				t.Fatal(want, got, err)
			}
		}
		slow, cancel := context.WithCancel(ctx)
		defer cancel()
		entered := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- op.Download(slow, s, false, func(data []byte) error {
				z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
				if err != nil || len(z.File) != len(personalParts) {
					return errors.New("压缩包错误")
				}
				close(entered)
				<-slow.Done()
				return io.ErrShortWrite
			})
		}()
		select {
		case <-entered:
		case err := <-done:
			t.Fatal(err)
		case <-time.After(10 * time.Second):
			t.Fatal("未进入交付")
		}
		check("personal_export", "generated")
		if err = op.Download(ctx, s, true, func([]byte) error { return nil }); err == nil {
			t.Fatal("慢发送未占用配额")
		}
		cancel()
		if !errors.Is(<-done, io.ErrShortWrite) {
			t.Fatal("写入异常丢失")
		}
		check("personal_export", "interrupted")
		if err = op.Download(ctx, s, true, func(data []byte) error {
			if bytes.Contains(data, []byte("@")) {
				t.Error("管理导出泄漏邮箱")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		check("admin_export", "written")
	})
}
