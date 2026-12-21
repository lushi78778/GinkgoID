package identity

import (
	"context"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// Operator 仅从浏览器 Cookie 构造，角色与账号编号必须在服务端重新查询。
type Operator struct{ Token, Browser string }

func (Operator) String() string   { return "<redacted>" }
func (Operator) GoString() string { return "<redacted>" }

// valid 只过滤格式错误的 Cookie。账号、用途、期限和安全版本仍须由数据库核验。
func (o Operator) valid() bool {
	if _, ok := decodeToken32(o.Token); !ok {
		return false
	}
	_, ok := decodeToken32(o.Browser)
	return ok
}

// SessionInfo 只包含已核验的账号编号和认证时间，不包含凭据或管理权限。
type SessionInfo struct {
	UserID, IssuedAt int64
}

// Session 校验浏览器、正式会话、时间窗、账号状态和安全版本。
// 返回值可用于定位账号和判断是否重新登录，不能替代业务写事务内的复核。
func (o Operator) Session(ctx context.Context, st *storage.Store, now int64) (SessionInfo, error) {
	if !o.valid() {
		return SessionInfo{}, ErrInvalidCredentials
	}
	th, bh := digestKey(o.Token), digestKey(o.Browser)
	var info SessionInfo
	err := st.QueryRow(ctx, `SELECT u.id,c.issued_at FROM login_credentials c JOIN users u ON u.id=c.user_id
 WHERE c.token_hash=? AND c.browser_hash=? AND c.purpose='session' AND c.issued_at<=? AND c.expires_at>?
 AND u.status='active' AND u.security_version=c.security_version`, th[:], bh[:], now, now).Scan(&info.UserID, &info.IssuedAt)
	if storage.IsNoRows(err) {
		return SessionInfo{}, ErrInvalidCredentials
	}
	if err != nil {
		return SessionInfo{}, storage.Classify(err)
	}
	return info, nil
}

func (o Operator) actor(ctx context.Context, s *storage.Store, admin, strong bool) (factorProof, error) {
	now := time.Now().Unix()
	p, err := proof(ctx, s, o.Token, o.Browser, now)
	if err != nil {
		return p, err
	}
	if p.first || strong && !p.recentVerified(now) {
		return p, ErrForbidden
	}
	if admin {
		// 管理列表也要求本站验证。写入仍由 strong 单独限制五分钟时效。
		if p.method != "verified" {
			return p, ErrForbidden
		}
		ok, err := IsUsableAdmin(ctx, s, p.id)
		if err != nil {
			return p, err
		}
		if !ok {
			return p, ErrForbidden
		}
		// 可用管理员查询已包含在用账号、可编辑和非共享三项条件。
		return p, nil
	}
	return p, editable(ctx, s, p.id)
}

// 管理列表的会话、角色和内容必须来自同一份已提交快照。读取失败时丢弃部分结果，
// 返回后再交给 HTTP 层渲染，避免在模板执行期间持有数据库连接。
func managementList[T any](ctx context.Context, s *storage.Store, o Operator, admin bool, read func(*storage.Store, factorProof) ([]T, error)) ([]T, error) {
	if !o.valid() {
		return nil, ErrInvalidCredentials
	}
	var result []T
	err := s.WithReadTx(ctx, func(tx *storage.Store) error {
		actor, err := o.actor(ctx, tx, admin, false)
		if err != nil {
			return err
		}
		result, err = read(tx, actor)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// 所有管理写操作先过滤无效会话，再统一按管理锁、账号锁的顺序复核。
func (o Operator) write(ctx context.Context, s *storage.Store, admin, strong bool, fn func(*storage.Store, factorProof, int64) error) error {
	pre, err := o.actor(ctx, s, admin, strong)
	if err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		if err := tx.LockUser(ctx, pre.id); err != nil {
			return err
		}
		p, err := o.actor(ctx, tx, admin, strong)
		if err != nil {
			return err
		}
		if p.id != pre.id || p.version != pre.version {
			return ErrForbidden
		}
		return fn(tx, p, time.Now().Unix())
	})
}

func auditManagement(ctx context.Context, tx *storage.Store, id int64, target, op, reason string, now int64) error {
	event := digestKey(NewBrowserToken())
	_, err := tx.Exec(ctx, "INSERT INTO management_events(event_id,actor_id,target,operation,reason,happened_at) VALUES(?,?,?,?,?,?)", event[:], id, target, op, reason, now)
	return err
}
