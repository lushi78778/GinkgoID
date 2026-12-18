package identity

import (
	"context"
	"fmt"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

const maxUnlinkNoticeAttempts = 24

// DeliverUnlinkNotice 每次抢占一条到期通知。发送失败或进程中断后按退避期限重试。
// SMTP 已接收而删除未提交时可能重复投递，邮件不含凭据或一次性链接。
func DeliverUnlinkNotice(ctx context.Context, st *storage.Store, send SendMail, now int64) (bool, error) {
	if send == nil || st.InTx() {
		return false, ErrInvalidInput
	}
	var id []byte
	var attempts int
	err := st.QueryRow(ctx, "SELECT event_id,attempts FROM unlink_notices WHERE available_at<=? AND attempts<? ORDER BY available_at,event_id LIMIT 1", now, maxUnlinkNoticeAttempts).Scan(&id, &attempts)
	if storage.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, storage.Classify(err)
	}
	delay := min(int64(3600), int64(60)<<min(attempts, 6))
	res, err := st.Exec(ctx, `UPDATE unlink_notices SET attempts=attempts+1,available_at=?
 WHERE event_id=? AND attempts=? AND available_at<=?`, now+delay, id, attempts, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	var provider, address string
	err = st.QueryRow(ctx, `SELECT n.provider,e.address FROM unlink_notices n JOIN user_emails e ON e.binding_id=n.binding_id
 WHERE n.event_id=? AND n.attempts=?`, id, attempts+1).Scan(&provider, &address)
	if storage.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, storage.Classify(err)
	}
	if err := send(ctx, mailer.Message{To: address, Subject: "GinkgoID 第三方身份解绑提醒", Body: fmt.Sprintf("您的账号已解除与 %s 的绑定。如非本人操作，请尽快检查登录方式并联系管理员。", provider)}); err != nil {
		return true, err
	}
	_, err = st.Exec(ctx, "DELETE FROM unlink_notices WHERE event_id=? AND attempts=?", id, attempts+1)
	return true, err
}

// CleanupExpired 每张表最多删除 limit 条。读池按到期索引选取主键，删除时重新检查到期时间，
// 避免误删同一浏览器刚替换的新挑战。不同表独立提交，失败时返回已完成的数量。
func CleanupExpired(ctx context.Context, st *storage.Store, now int64, limit int) (int64, error) {
	if limit < 1 || limit > 256 || st.InTx() {
		return 0, ErrInvalidInput
	}
	var total int64
	for _, target := range []struct{ table, key string }{
		{"privacy_outbox", "event_id"}, {"op_grants", "grant_hash"}, {"op_consents", "consent_key"}, {"security_notices", "event_id"}, {"external_flows", "scope_hash"}, {"passkey_challenges", "scope_hash"},
		{"email_challenges", "challenge_hash"}, {"login_credentials", "token_hash"}, {"bootstrap_tokens", "token_hash"}, {"authorization_codes", "digest"},
	} {
		rows, err := st.Query(ctx, fmt.Sprintf("SELECT %s FROM %s WHERE expires_at<=? ORDER BY expires_at,%s LIMIT ?", target.key, target.table, target.key), now, limit)
		if err != nil {
			return total, err
		}
		args := []any{now}
		for rows.Next() {
			var key []byte
			if err := rows.Scan(&key); err != nil {
				rows.Close()
				return total, storage.Classify(err)
			}
			args = append(args, key)
		}
		if err := rows.Close(); err != nil {
			return total, storage.Classify(err)
		}
		if err := rows.Err(); err != nil {
			return total, storage.Classify(err)
		}
		if len(args) == 1 {
			continue
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)-1), ",")
		res, err := st.Exec(ctx, fmt.Sprintf("DELETE FROM %s WHERE expires_at<=? AND %s IN (%s)", target.table, target.key, placeholders), args...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	// 清理已过期的持久化安全预算窗口，避免表无限增长。
	type budgetKey struct {
		bucket string
		digest []byte
		start  int64
	}
	brows, err := st.Query(ctx, "SELECT bucket,key_digest,window_start FROM security_budgets WHERE window_end<=? ORDER BY window_end,bucket,key_digest,window_start LIMIT ?", now, limit)
	if err != nil {
		return total, err
	}
	var budgets []budgetKey
	for brows.Next() {
		var k budgetKey
		if err := brows.Scan(&k.bucket, &k.digest, &k.start); err != nil {
			brows.Close()
			return total, storage.Classify(err)
		}
		budgets = append(budgets, k)
	}
	if err := brows.Close(); err != nil {
		return total, storage.Classify(err)
	}
	if err := brows.Err(); err != nil {
		return total, storage.Classify(err)
	}
	if len(budgets) > 0 {
		var deleted int64
		err = st.WithTx(ctx, func(tx *storage.Store) error {
			for _, k := range budgets {
				res, err := tx.Exec(ctx, "DELETE FROM security_budgets WHERE window_end<=? AND bucket=? AND key_digest=? AND window_start=?", now, k.bucket, k.digest, k.start)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				deleted += n
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		total += deleted
	}
	// 清理已耗尽重试上限的不可达解绑通知。
	urows, err := st.Query(ctx, "SELECT event_id FROM unlink_notices WHERE attempts>=? ORDER BY available_at,event_id LIMIT ?", maxUnlinkNoticeAttempts, limit)
	if err != nil {
		return total, err
	}
	uargs := []any{maxUnlinkNoticeAttempts}
	for urows.Next() {
		var key []byte
		if err := urows.Scan(&key); err != nil {
			urows.Close()
			return total, storage.Classify(err)
		}
		uargs = append(uargs, key)
	}
	if err := urows.Close(); err != nil {
		return total, storage.Classify(err)
	}
	if err := urows.Err(); err != nil {
		return total, storage.Classify(err)
	}
	if len(uargs) > 1 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(uargs)-1), ",")
		res, err := st.Exec(ctx, fmt.Sprintf("DELETE FROM unlink_notices WHERE attempts>=? AND event_id IN (%s)", placeholders), uargs...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// 收件人取自变更前的已验证绑定。仅保留投递所需信息，随业务事务一同回滚。
func queueSecurityNotice(ctx context.Context, tx *storage.Store, id int64, kind string, now int64) error {
	if !tx.InTx() {
		return ErrInvalidState
	}
	event := digestKey(NewBrowserToken())
	res, err := tx.Exec(ctx, `INSERT INTO security_notices(event_id,kind,address,available_at,expires_at)
 SELECT ?,?,address,?,? FROM user_emails WHERE user_id=?`, event[:], kind, now, now+86400, id)
	if err != nil {
		return err
	}
	return requireOne(res.RowsAffected())
}

// DeliverSecurityNotice 通过条件更新取得投递租约。进程在发送后中断可能重复通知。
func DeliverSecurityNotice(ctx context.Context, st *storage.Store, send SendMail, now int64) (bool, error) {
	if send == nil || st.InTx() {
		return false, ErrInvalidInput
	}
	var id []byte
	var attempts int
	var address, kind string
	err := st.QueryRow(ctx, `SELECT event_id,attempts,address,kind FROM security_notices
 WHERE available_at<=? AND expires_at>? ORDER BY available_at,event_id LIMIT 1`, now, now).Scan(&id, &attempts, &address, &kind)
	if storage.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, storage.Classify(err)
	}
	delay := min(int64(3600), int64(60)<<min(attempts, 6))
	res, err := st.Exec(ctx, "UPDATE security_notices SET attempts=attempts+1,available_at=? WHERE event_id=? AND attempts=? AND available_at<=? AND expires_at>?", now+delay, id, attempts, now, now)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	body := "您的账号已使用恢复流程，原登录设备已失效。"
	if kind == "role" {
		body = "您的账号参与了管理员角色变更。"
	}
	if kind == "email_change" {
		body = "您的账号已更换绑定邮箱。"
	}
	if err := send(ctx, mailer.Message{To: address, Subject: "GinkgoID 账号安全提醒", Body: body + "如非本人操作，请立即联系站点管理员。"}); err != nil {
		return true, err
	}
	_, err = st.Exec(ctx, "DELETE FROM security_notices WHERE event_id=? AND attempts=?", id, attempts+1)
	return true, err
}
