package identity

import (
	"context"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

const maxUnlinkNoticeAttempts = 24

// 发送前先持久化下次可领取时间。首轮等待一分钟，之后翻倍，最长一小时。
func nextNoticeAttempt(now int64, attempts int) int64 {
	return now + min(int64(3600), int64(60)<<min(attempts, 6))
}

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
	res, err := st.Exec(ctx, `UPDATE unlink_notices SET attempts=attempts+1,available_at=?
 WHERE event_id=? AND attempts=? AND available_at<=?`, nextNoticeAttempt(now, attempts), id, attempts, now)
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
	res, err := st.Exec(ctx, "UPDATE security_notices SET attempts=attempts+1,available_at=? WHERE event_id=? AND attempts=? AND available_at<=? AND expires_at>?", nextNoticeAttempt(now, attempts), id, attempts, now, now)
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

// 诊断、指标和领取任务共用同一到期条件，排除已过期或无法关联收件人的通知。
const duePrivacyMail = " FROM privacy_outbox o JOIN user_emails e ON e.user_id=o.user_id WHERE o.available_at<=? AND o.expires_at>?"

// PrivacyBacklog 在同一条查询中统计可投递通知和应处置的注销申请。
func PrivacyBacklog(ctx context.Context, st *storage.Store, now int64) (notices, closures int64, err error) {
	err = st.QueryRow(ctx, "SELECT (SELECT COUNT(*)"+duePrivacyMail+"),(SELECT COUNT(*) FROM closures WHERE due_at<=?)", now, now, now).Scan(&notices, &closures)
	if err != nil {
		return 0, 0, storage.Classify(err)
	}
	return notices, closures, nil
}

// DeliverPrivacyNotice 处理一条注销或撤销通知。未取得租约时不发信，也不计入投递失败。
func DeliverPrivacyNotice(ctx context.Context, st *storage.Store, send SendMail, now int64) (bool, error) {
	if send == nil || st.InTx() {
		return false, ErrInvalidInput
	}
	var event []byte
	var address, kind string
	var n int
	err := st.QueryRow(ctx, "SELECT o.event_id,e.address,o.kind,o.attempts"+duePrivacyMail+" ORDER BY o.available_at,o.event_id LIMIT 1", now, now).Scan(&event, &address, &kind, &n)
	if storage.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, storage.Classify(err)
	}
	res, err := st.Exec(ctx, "UPDATE privacy_outbox SET attempts=attempts+1,available_at=? WHERE event_id=? AND attempts=? AND available_at<=? AND expires_at>?", nextNoticeAttempt(now, n), event, n, now, now)
	if err != nil {
		return false, err
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return false, err
	}
	body := "账号已进入 15 天注销冷静期。"
	if kind == "cancelled" {
		body = "账号注销申请已撤销。"
	}
	if err = send(ctx, mailer.Message{To: address, Subject: "GinkgoID 账号安全提醒", Body: body + "如非本人操作请联系管理员。"}); err != nil {
		return true, err
	}
	_, err = st.Exec(ctx, "DELETE FROM privacy_outbox WHERE event_id=? AND attempts=?", event, n+1)
	return true, err
}
