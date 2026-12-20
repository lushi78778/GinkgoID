package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// 在账号页读取授权清单时插入一次真实的管理提交。进行中的读取应保持原快照，
// 下一次请求则必须拒绝旧会话，重新登录后按受限个人账号口径展示。
func TestAccountPolicySnapshot(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		st, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		owner, _ := bootstrapPasswordAdmin(t, st, h, "owner", "owner@example.org", now)
		user := registerUser(t, st, h, "visitor", "visitor@example.org", "source", now)
		admin := loginOperator(t, st, h, owner, "admin-password-123")
		visitor := loginOperator(t, st, h, user, "user-password-123")
		now = time.Now().Unix()
		options, err := admin.Privacy(ctx, st, now)
		if err != nil || !options.LastAdmin || options.CanClose {
			t.Fatal("最后管理员不能申请注销", err)
		}
		options, err = visitor.Privacy(ctx, st, now)
		if err != nil || options.LastAdmin || !options.CanClose || !options.CanExport {
			t.Fatal("普通账号隐私操作错误", err)
		}
		wrong := Operator{visitor.Token, NewBrowserToken()}
		if v, err := wrong.Account(ctx, st, now, nil); !errors.Is(err, ErrInvalidCredentials) || v.Name != "" {
			t.Fatal("错配的浏览器读取账号", err)
		}
		if _, err := wrong.Privacy(ctx, st, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("错配的浏览器读取隐私页", err)
		}
		broken := errors.New("模拟读取授权清单失败")
		if v, err := visitor.Account(ctx, st, now, func(context.Context, *storage.Store, int64) ([]string, error) { return []string{"partial"}, broken }); !errors.Is(err, broken) || v.Name != "" || len(v.Applications) > 0 {
			t.Fatal("失败时返回了部分账号信息", err)
		}
		rev := securityVersion(t, st, user.ID)
		view, err := visitor.Account(ctx, st, now, func(ctx context.Context, tx *storage.Store, id int64) ([]string, error) {
			if !tx.InTx() || id != user.ID {
				t.Fatal("授权清单未绑定账号快照")
			}
			if err := admin.ManageUser(ctx, st, user.Subject, rev, "restrict", "限制修改", ""); err != nil {
				return nil, err
			}
			return []string{"alpha"}, nil
		})
		if err != nil || view.Restricted || view.Subject != user.Subject || !view.CanEnroll || view.MaskedEmail == "" || view.MaskedEmail == "visitor@example.org" {
			t.Fatal("同一页混用了策略变更前后的结果", err)
		}
		if _, err := visitor.Account(ctx, st, now, nil); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("策略变更后仍能使用旧会话", err)
		}
		visitor = loginOperator(t, st, h, user, "user-password-123")
		now = time.Now().Unix()
		view, err = visitor.Account(ctx, st, now, func(context.Context, *storage.Store, int64) ([]string, error) { return []string{"alpha"}, nil })
		if err != nil || !view.Restricted || !view.CanManageAuthorizations || len(view.Applications) != 1 || view.Name != user.Username || view.Subject != "" || view.MaskedEmail != "" || view.CreatedAt != 0 || view.CanEnroll || view.Admin || view.Linked != nil || view.Passkeys != nil {
			t.Fatal("受限个人账号的资料或撤回授权范围错误", err)
		}
		if _, err := visitor.Privacy(ctx, st, now); !errors.Is(err, ErrForbidden) {
			t.Fatal("受限账号可进入隐私页", err)
		}
	})
}
