package identity

import (
	"context"
	"fmt"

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
