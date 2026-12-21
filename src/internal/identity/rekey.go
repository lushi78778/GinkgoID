package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// KeyReference 仅用于识别高熵随机密钥，不保存或显示密钥材料。
func KeyReference(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:16])
}

// RotationReport 报告当前库中两代密文数量。未识别的密文必须停止处理。
type RotationReport struct{ Old, New int }

// RotateFactors 必须在实例锁内执行。先完整预检，再按主体编号分批重封。
// 每条密文尝试两代密钥，已提交的批次重跑时只验证、不重复写入。
func RotateFactors(ctx context.Context, s *storage.Store, old, next []byte, apply bool, batches int) (RotationReport, error) {
	var result RotationReport
	if bytes.Equal(old, next) || batches < 0 {
		return result, ErrInvalidInput
	}
	before, err := NewMFA(old)
	if err != nil {
		return result, err
	}
	after, err := NewMFA(next)
	if err != nil {
		return result, err
	}
	var current string
	if err := s.QueryRow(ctx, "SELECT detail FROM offline_guards WHERE purpose='mfa'").Scan(&current); err != nil && !storage.IsNoRows(err) {
		return result, err
	}
	if current != "" && current != KeyReference(old) && current != KeyReference(next) {
		return result, ErrInvalidState
	}
	pair := KeyReference(old) + "." + KeyReference(next)
	var guard string
	err = s.QueryRow(ctx, "SELECT detail FROM offline_guards WHERE purpose='rotation'").Scan(&guard)
	if err != nil && !storage.IsNoRows(err) {
		return result, err
	}
	if guard != "" && guard != pair {
		return result, ErrInvalidState
	}
	scan := func(write bool) error {
		var last int64
		for {
			rows, err := s.Query(ctx, "SELECT user_id,sealed_secret FROM login_totp WHERE user_id>? AND length(sealed_secret)>0 ORDER BY user_id LIMIT 64", last)
			if err != nil {
				return err
			}
			type change struct {
				id        int64
				old, next []byte
			}
			var changes []change
			count := 0
			for rows.Next() {
				var raw []byte
				if err = rows.Scan(&last, &raw); err != nil {
					rows.Close()
					return err
				}
				count++
				aad := (factorProof{id: last}).secretAAD()
				if _, e := after.box.Open(nil, nil, raw, aad); e == nil {
					if !write {
						result.New++
					}
					continue
				}
				plain, e := before.box.Open(nil, nil, raw, aad)
				if e != nil {
					rows.Close()
					return errors.New("存在未识别的动态码密文，禁止退役")
				}
				if !write {
					result.Old++
				} else {
					changes = append(changes, change{last, raw, after.box.Seal(nil, nil, plain, aad)})
				}
				clear(plain)
			}
			if err = rows.Err(); err != nil {
				rows.Close()
				return err
			}
			if err = rows.Close(); err != nil {
				return err
			}
			if len(changes) > 0 {
				err = s.WithTx(ctx, func(tx *storage.Store) error {
					for _, c := range changes {
						r, e := tx.Exec(ctx, "UPDATE login_totp SET sealed_secret=? WHERE user_id=? AND sealed_secret=?", c.next, c.id, c.old)
						if e != nil {
							return e
						}
						if e = requireOne(r.RowsAffected()); e != nil {
							return e
						}
					}
					return nil
				})
				if err != nil {
					return err
				}
				result.Old -= len(changes)
				result.New += len(changes)
				if batches > 0 {
					batches--
					if batches == 0 {
						return nil
					}
				}
			}
			if count < 64 {
				return nil
			}
		}
	}
	if err = scan(false); err != nil || !apply {
		return result, err
	}
	if guard == "" {
		if _, err = s.Exec(ctx, "INSERT INTO offline_guards VALUES('rotation',?)", pair); err != nil {
			return result, err
		}
	}
	if err = scan(true); err != nil || result.Old != 0 {
		return result, err
	}
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if _, e := tx.Exec(ctx, "DELETE FROM offline_guards WHERE purpose IN ('rotation','mfa')"); e != nil {
			return e
		}
		_, e := tx.Exec(ctx, "INSERT INTO offline_guards VALUES('mfa',?)", KeyReference(next))
		return e
	})
	return result, err
}

// CheckOfflineState 防止在混合密钥或尚未核对的恢复库上启动公开服务。
func CheckOfflineState(ctx context.Context, s *storage.Store, mfa []byte, review string) error {
	rows, err := s.Query(ctx, "SELECT purpose,detail FROM offline_guards")
	if err != nil {
		return err
	}
	defer rows.Close()
	matched := false
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return err
		}
		switch kind {
		case "rotation":
			return errors.New("密钥轮换未完成")
		case "mfa":
			if len(mfa) != 32 || value != KeyReference(mfa) {
				return errors.New("当前动态码密钥与轮换记录不符")
			}
		case "restore":
			if review == "" || value != review {
				return errors.New("恢复库处于隔离状态")
			}
			matched = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if review != "" && !matched {
		return ErrInvalidState
	}
	return nil
}

// VerifyFactorKey 在生成备份或恢复放行前校验每条有效密文，防止错误标注旧备份。
func VerifyFactorKey(ctx context.Context, s *storage.Store, key []byte) error {
	m, err := NewMFA(key)
	if err != nil {
		return err
	}
	rows, err := s.Query(ctx, "SELECT user_id,sealed_secret FROM login_totp WHERE length(sealed_secret)>0")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var sealed []byte
		if err := rows.Scan(&id, &sealed); err != nil {
			return err
		}
		plain, err := m.box.Open(nil, nil, sealed, (factorProof{id: id}).secretAAD())
		if err != nil {
			return errors.New("动态码密钥无法解密当前数据")
		}
		clear(plain)
	}
	return rows.Err()
}

// ConfirmRecovery 必须在独占实例期间核对新管理员近期强认证，先持久化新备份再原子解除隔离。
func ConfirmRecovery(ctx context.Context, s *storage.Store, key []byte, plan string, save func() error) error {
	if len(plan) != 64 || save == nil {
		return ErrInvalidInput
	}
	if err := CheckOfflineState(ctx, s, key, plan); err != nil {
		return err
	}
	if err := VerifyFactorKey(ctx, s, key); err != nil {
		return err
	}
	admin, err := recoveryAdmin(ctx, s)
	if err != nil {
		return err
	}
	if err := save(); err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		// 慢盘写入新备份时，强认证可能已经过期。必须在解除隔离的事务内再次核对同一人。
		current, err := recoveryAdmin(ctx, tx)
		if err != nil {
			return err
		}
		if current != admin {
			return ErrInvalidState
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_credentials"); err != nil {
			return err
		}
		res, err := tx.Exec(ctx, "DELETE FROM offline_guards WHERE purpose='restore' AND detail=?", plan)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrInvalidState
		}
		_, err = tx.Exec(ctx, "INSERT INTO offline_guards VALUES('confirmed',?)", plan)
		return err
	})
}

// 角色、可用资格和近期认证必须属于同一账号。冻结或恢复中的管理员会话不能作为证明。
func recoveryAdmin(ctx context.Context, s *storage.Store) (int64, error) {
	n, err := CountUsableAdmins(ctx, s)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, errors.New("需要唯一的新管理员完成隔离验证")
	}
	now := time.Now().Unix()
	var id int64
	err = s.QueryRow(ctx, `SELECT u.id`+usableAdmin+` AND EXISTS(
        SELECT 1 FROM login_credentials c WHERE c.user_id=u.id AND c.security_version=u.security_version
        AND c.auth_method='verified' AND c.purpose='session' AND c.expires_at>? AND c.issued_at>? AND c.issued_at<=?)`, now, now-300, now).Scan(&id)
	if storage.IsNoRows(err) {
		return 0, errors.New("请在隔离入口完成管理员强认证")
	}
	if err != nil {
		return 0, storage.Classify(err)
	}
	return id, nil
}
