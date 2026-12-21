package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// 先确认原管理员可读，再由接任者通过网页同一入口提交降级。
// 正在读取的页面看不到新提交，下一次请求必须重新检查角色与会话。
func TestManagementReadSnapshot(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		st, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		owner, _ := bootstrapPasswordAdmin(t, st, h, "owner", "owner@example.org", now)
		next := registerUser(t, st, h, "successor", "next@example.org", "source", now)
		a := loginOperator(t, st, h, owner, "admin-password-123")
		b := loginOperator(t, st, h, next, "user-password-123")
		denied := func(o Operator, want error) {
			t.Helper()
			if users, err := o.Users(ctx, st, 0); !errors.Is(err, want) || users != nil {
				t.Fatal("用户列表权限错误", err)
			}
			if events, err := o.ManagementEvents(ctx, st); !errors.Is(err, want) || events != nil {
				t.Fatal("管理审计权限错误", err)
			}
			if apps, err := o.Apps(ctx, st, true, ApplicationQuery{}); !errors.Is(err, want) || apps != nil {
				t.Fatal("管理应用权限错误", err)
			}
		}
		denied(b, ErrForbidden)
		key := digestKey(a.Token)
		if _, err := st.Exec(ctx, "UPDATE login_credentials SET auth_method='external' WHERE token_hash=?", key[:]); err != nil {
			t.Fatal(err)
		}
		denied(a, ErrForbidden)
		a = loginOperator(t, st, h, owner, "admin-password-123")
		denied(Operator{a.Token, NewBrowserToken()}, ErrInvalidCredentials)
		if err := a.ManageUser(ctx, st, next.Subject, securityVersion(t, st, next.ID), "promote", "准备交接", ""); err != nil {
			t.Fatal(err)
		}
		denied(b, ErrInvalidCredentials)
		b = loginOperator(t, st, h, next, "user-password-123")
		rev := securityVersion(t, st, owner.ID)
		results, err := managementList(ctx, st, a, true, func(tx *storage.Store, p factorProof) ([]bool, error) {
			if !tx.InTx() || p.id != owner.ID {
				t.Fatal("未使用当前操作者的只读快照")
			}
			if _, err := tx.Exec(ctx, "UPDATE users SET status=status WHERE id=?", owner.ID); err == nil {
				t.Fatal("只读快照允许写入")
			}
			if err := b.ManageUser(ctx, st, owner.Subject, rev, "demote", "完成交接", ""); err != nil {
				return nil, err
			}
			admin, err := IsUsableAdmin(ctx, tx, p.id)
			return []bool{admin}, err
		})
		if err != nil || len(results) != 1 || !results[0] {
			t.Fatal("列表混用了交接前后的数据", err)
		}
		denied(a, ErrInvalidCredentials)
		denied(loginOperator(t, st, h, owner, "admin-password-123"), ErrForbidden)
		if users, err := b.Users(ctx, st, 0); err != nil || len(users) != 2 || users[0].Admin || !users[1].Self || users[0].Email == "owner@example.org" {
			t.Fatal("新管理员读取的账号清单错误", err)
		}
		if events, err := b.ManagementEvents(ctx, st); err != nil || len(events) < 2 {
			t.Fatal("新管理员读取的操作记录不完整", err)
		}
		if _, err := b.Apps(ctx, st, true, ApplicationQuery{}); err != nil {
			t.Fatal(err)
		}
		broken := errors.New("读取列表中断")
		partial, err := managementList(ctx, st, b, true, func(*storage.Store, factorProof) ([]string, error) { return []string{"partial"}, broken })
		if !errors.Is(err, broken) || partial != nil {
			t.Fatal("查询失败仍返回部分列表", err)
		}
	})
}
