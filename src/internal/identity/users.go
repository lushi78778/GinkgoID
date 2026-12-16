package identity

// 实现 2.0 的最小用户创建原型：规范化用户名、分配随机主体，并在主体唯一冲突时有限重试。
// 用户名、邮箱与状态机在后续里程碑扩展；这里先固定主体分配的事务与冲突语义。

import (
	"context"
	"errors"
	"io"

	"github.com/lushi78778/GinkgoID/src/internal/model"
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

// SubjectRepository 限定分配永久主体需要的存储能力。
type SubjectRepository interface {
	InsertPending(context.Context, [16]byte, string, int64) (int64, error)
	SubjectExists(context.Context, [16]byte) (bool, error)
}

// CreateUser 原子创建 pending 状态账号并分配随机主体。
// 主体冲突时重新生成并重试，最多 maxSubjectAttempts 次；用户名冲突原样返回 storage.ErrConflict。
// r 为空时使用系统 CSPRNG；测试可注入确定性随机源。
func CreateUser(ctx context.Context, st SubjectRepository, r io.Reader, rawUsername string, now int64) (User, error) {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	for attempt := 0; attempt < maxSubjectAttempts; attempt++ {
		subject, err := NewSubject(r)
		if err != nil {
			return User{}, err
		}
		raw, err := DecodeSubject(subject)
		if err != nil {
			return User{}, err
		}
		userID, err := st.InsertPending(ctx, raw, username, now)
		if err == nil {
			return User{ID: userID, Subject: subject, Username: username, Status: "pending"}, nil
		}
		if !errors.Is(err, storage.ErrConflict) {
			return User{}, err
		}
		// 只有主体确实已被占用才重新生成；否则冲突来自用户名等其它唯一键，直接返回。
		subjectExists, qerr := st.SubjectExists(ctx, raw)
		if qerr != nil {
			return User{}, qerr
		}
		if !subjectExists {
			return User{}, err
		}
	}
	return User{}, ErrSubjectCollision
}
