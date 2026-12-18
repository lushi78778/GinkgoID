package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// AdvanceAuthorizationRevision 由持有实例锁的启动流程调用。修订只能前进，
// 避免运维恢复旧配置后再次接受已经停止使用的授权。
func AdvanceAuthorizationRevision(ctx context.Context, s *storage.Store, revision int64) error {
	if revision < 1 {
		return errors.New("授权修订必须为正整数")
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		var current int64
		if err := tx.QueryRow(ctx, "SELECT authorization_revision FROM instance_meta WHERE id=1").Scan(&current); err != nil {
			return storage.Classify(err)
		}
		if revision < current {
			return fmt.Errorf("配置的 OIDC 授权修订 %d 低于数据库中的 %d", revision, current)
		}
		if revision == current {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE instance_meta SET authorization_revision=? WHERE id=1", revision); err != nil {
			return err
		}
		// 业务校验使用修订相等条件。到期标记用于让清理任务及时移除旧记录。
		if _, err := tx.Exec(ctx, "UPDATE op_grants SET expires_at=0 WHERE authorization_revision=? AND phase IN ('code','issued','revoked') AND expires_at>0", current); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE op_consents SET expires_at=0 WHERE authorization_revision=? AND expires_at>0", current)
		return err
	})
}
