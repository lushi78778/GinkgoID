package identity

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// updateEmailScope 在管理员写事务与客户端锁内更新接收说明，并使旧邮箱授权失效。
func updateEmailScope(ctx context.Context, tx *storage.Store, old, next Application) error {
	next.EmailRecipient = strings.TrimSpace(next.EmailRecipient)
	next.EmailContact = strings.TrimSpace(next.EmailContact)
	next.EmailPurpose = strings.TrimSpace(next.EmailPurpose)
	if next.EmailPurpose != "" || next.EmailRecipient != "" || next.EmailContact != "" {
		contact, _, err := model.NormalizeEmail(next.EmailContact)
		if err != nil || len(contact) > 254 {
			return FieldError("请填写接收方的有效联系邮箱")
		}
		next.EmailContact = contact
		if next.EmailRecipient == "" || !utf8.ValidString(next.EmailRecipient) || utf8.RuneCountInString(next.EmailRecipient) > 100 {
			return FieldError("接收方名称须为 1 至 100 个字符")
		}
		if next.EmailPurpose == "" || !utf8.ValidString(next.EmailPurpose) || utf8.RuneCountInString(next.EmailPurpose) > 500 {
			return FieldError("请填写邮箱用途和处理方式，限 500 个字符")
		}
	}
	if old.EmailRecipient == next.EmailRecipient && old.EmailContact == next.EmailContact && old.EmailPurpose == next.EmailPurpose {
		return ErrInvalidState
	}
	if _, err := tx.Exec(ctx, "UPDATE op_clients SET email_recipient=?,email_contact=?,email_purpose=? WHERE client_id=?",
		next.EmailRecipient, next.EmailContact, next.EmailPurpose, old.ID); err != nil {
		return err
	}
	const grantedEmail = "client_id=? AND INSTR(CONCAT(' ',scope,' '),' email ')>0"
	if _, err := tx.Exec(ctx, `UPDATE op_consents SET scope=TRIM(REPLACE(CONCAT(' ',scope,' '),' email ',' ')) WHERE `+grantedEmail, old.ID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE op_grants SET
 expires_at=CASE WHEN phase='pending' THEN expires_at ELSE 0 END,
 phase=CASE WHEN phase='pending' THEN 'denied' ELSE 'revoked' END
 WHERE `+grantedEmail+` AND phase IN ('pending','code','issued')`, old.ID)
	return err
}
