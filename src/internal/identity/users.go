package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"io"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// maxSubjectAttempts 是主体唯一冲突时的最大生成次数。16 字节随机值的冲突概率可忽略，仅作防御。
const maxSubjectAttempts = 3

// ErrInvalidInput 表示用户名或状态不符合规范。
var ErrInvalidInput = errors.New("用户名或账号状态无效")

// ErrSubjectCollision 表示连续生成的主体都与现有记录冲突，重试次数已用尽。
var ErrSubjectCollision = errors.New("主体标识连续冲突，重试次数已用尽")

// User 是创建成功后的最小身份视图。ID 只在内部使用，对外身份是 Subject。
type User struct {
	ID       int64
	Subject  string
	Username string
	Status   string
}

// insertAccount 只在调用方的建号事务中使用。只重试主体唯一冲突，不能把角色、
// 邮箱或外部身份的冲突当作主体冲突重放。用户名由各入口在进入事务前规范化。
func insertAccount(ctx context.Context, tx *storage.Store, r io.Reader, username string, status Status, now int64) (User, error) {
	for range maxSubjectAttempts {
		raw, err := newSubject(r)
		if err != nil {
			return User{}, err
		}
		id, err := tx.InsertAccount(ctx, raw, username, string(status), now)
		if err == nil {
			return User{ID: id, Subject: base64.RawURLEncoding.EncodeToString(raw[:]), Username: username, Status: string(status)}, nil
		}
		if !errors.Is(err, storage.ErrConflict) {
			return User{}, err
		}
		exists, err := tx.SubjectExists(ctx, raw)
		if err != nil {
			return User{}, err
		}
		if !exists {
			return User{}, ErrUsernameTaken
		}
	}
	return User{}, ErrSubjectCollision
}
