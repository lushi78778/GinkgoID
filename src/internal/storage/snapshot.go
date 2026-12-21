package storage

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 逻辑恢复限同引擎和兼容归档格式。读取既定列顺序，旧归档可缺少不会恢复的会话和同意表。
const SnapshotLimit = 32 << 20
const format = "GinkgoID/v2/schema13/backup1"

type Snapshot struct {
	Issuer, Instance, KeyRef string
	Engine                   Driver
	Created                  int64
	Tables                   map[string][][]any
}

func (Snapshot) String() string   { return "<redacted>" }
func (Snapshot) GoString() string { return "<redacted>" }
func box(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("备份需要独立的 32 字节密钥")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}
func columns(t tableSpec) string {
	var cols []string
	for _, c := range t.Columns {
		cols = append(cols, c.Name)
	}
	return strings.Join(cols, ",")
}

// Backup 由持有实例锁的命令调用。一个只读快照覆盖整份归档，限制包体与行数。
func Backup(ctx context.Context, s *Store, key []byte, ref string) ([]byte, error) {
	a, err := box(key)
	if err != nil {
		return nil, err
	}
	snap := Snapshot{Engine: s.Driver(), KeyRef: ref, Created: time.Now().Unix(), Tables: make(map[string][][]any)}
	err = s.WithReadTx(ctx, func(tx *Store) error {
		var id []byte
		if err := tx.QueryRow(ctx, "SELECT issuer,instance_id FROM instance_meta WHERE id=1").Scan(&snap.Issuer, &id); err != nil {
			return err
		}
		snap.Instance = hex.EncodeToString(id)
		budget := SnapshotLimit
		for _, t := range logicalContract {
			// 仅保留恢复白名单和计划核对所需的两张表，排除会话、令牌及瞬时挑战。
			if t.Name != "login_totp" && t.Name != "user_roles" && !slices.Contains(recoveryTables, t.Name) {
				continue
			}
			rows, err := tx.Query(ctx, "SELECT "+columns(t)+" FROM "+t.Name)
			if err != nil {
				return err
			}
			snap.Tables[t.Name] = nil
			for rows.Next() {
				row := make([]any, len(t.Columns))
				args := make([]any, len(row))
				for i := range row {
					args[i] = &row[i]
				}
				if err := rows.Scan(args...); err != nil {
					rows.Close()
					return err
				}
				budget -= 64 + len(row)*24
				for _, v := range row {
					switch x := v.(type) {
					case []byte:
						budget -= len(x)
					case string:
						budget -= len(x)
					}
				}
				if budget < 0 {
					rows.Close()
					return errors.New("逻辑快照超限，请使用引擎级一致备份")
				}
				snap.Tables[t.Name] = append(snap.Tables[t.Name], row)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(snap); err != nil {
		return nil, err
	}
	if buf.Len()+a.Overhead() > SnapshotLimit {
		return nil, errors.New("备份超限")
	}
	return a.Seal(nil, nil, buf.Bytes(), []byte(format)), nil
}

func OpenSnapshot(data, key []byte) (Snapshot, error) {
	var snap Snapshot
	if len(data) > SnapshotLimit {
		return snap, errors.New("文件过大")
	}
	a, err := box(key)
	if err != nil {
		return snap, err
	}
	raw, err := a.Open(nil, nil, data, []byte(format))
	if err != nil {
		return snap, errors.New("备份认证失败")
	}
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&snap); err != nil {
		return Snapshot{}, errors.New("备份格式错误")
	}
	return snap, nil
}

// 恢复计划绑定源密文与目标实例，不能将旧批准复用于其他目标。
func RecoveryPlan(ctx context.Context, s *Store, data, key []byte) (Snapshot, string, error) {
	snap, err := OpenSnapshot(data, key)
	if err != nil {
		return Snapshot{}, "", err
	}
	var issuer string
	var id []byte
	if err = s.QueryRow(ctx, "SELECT issuer,instance_id FROM instance_meta WHERE id=1").Scan(&issuer, &id); err != nil {
		return Snapshot{}, "", err
	}
	if issuer != snap.Issuer || s.Driver() != snap.Engine || snap.Instance == hex.EncodeToString(id) {
		return Snapshot{}, "", errors.New("需同引擎同发行方的新隔离库")
	}
	digest := sha256.New()
	digest.Write(id)
	digest.Write(data)
	return snap, hex.EncodeToString(digest.Sum(nil)), nil
}

// ApplyRecovery 只向空目标导入。未获独立证明的历史身份一律冻结，丢弃旧角色、认证材料和授权。
// 保留冷静期证据但隔离旧任务，禁止自动销毁或重新激活历史主体。
func ApplyRecovery(ctx context.Context, s *Store, data, key []byte, expected string) error {
	snap, plan, err := RecoveryPlan(ctx, s, data, key)
	if err != nil {
		return err
	}
	if expected != plan {
		return errors.New("恢复计划不匹配")
	}
	return s.WithTx(ctx, func(tx *Store) error {
		var previous string
		err := tx.QueryRow(ctx, "SELECT detail FROM offline_guards WHERE purpose='restore'").Scan(&previous)
		if err == nil && previous == plan {
			return nil
		}
		if err != nil && !IsNoRows(err) {
			return err
		}
		for _, t := range logicalContract {
			if t.Name == "schema_migrations" || t.Name == "instance_meta" {
				continue
			}
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM "+t.Name+")").Scan(&exists); err != nil {
				return err
			}
			if exists {
				return errors.New("目标必须是空的已初始化实例")
			}
		}
		if _, err := tx.Exec(ctx, "INSERT INTO offline_guards VALUES('restore',?)", plan); err != nil {
			return err
		}
		// 只导入允许保留的数据，按外键依赖顺序执行。新实例永不导入旧会话、邮件和认证因子。
		for _, name := range recoveryTables {
			for _, t := range logicalContract {
				if t.Name != name {
					continue
				}
				rows, ok := snap.Tables[name]
				if !ok {
					return fmt.Errorf("缺少备份表 %s", name)
				}
				q := "INSERT INTO " + name + "(" + columns(t) + ") VALUES(?" + strings.Repeat(",?", len(t.Columns)-1) + ")"
				for _, row := range rows {
					if len(row) != len(t.Columns) {
						return ErrConstraint
					}
					if _, err := tx.Exec(ctx, q, row...); err != nil {
						return err
					}
				}
			}
		}
		for _, q := range []string{
			"UPDATE users SET security_version=security_version+1,status='disabled' WHERE status<>'deleted'",
			"UPDATE account_policies SET can_edit_identity=0,can_bind_external=0,can_close_account=0,can_export_data=0",
			"UPDATE clients SET status='deleted'",
			"UPDATE portal_apps SET stage='deleted',reserved_domain=NULL,proof='',revision=revision+1",
			"UPDATE privacy_events SET outcome='unknown' WHERE outcome='generated'",
			// 历史注销只保留时间证据，原撤销票据不得生效。
			"INSERT INTO privacy_events(event_id,user_id,kind,outcome,created_at) SELECT ticket,user_id,'historical_closure','isolated',due_at FROM closures",
			"DELETE FROM closures",
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		// 冻结范围由数据库实际主键确定，后续普通启用操作不能把未知历史认作现状。
		var high int64
		if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(id),0) FROM users").Scan(&high); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO offline_guards VALUES('hold',?)", strconv.FormatInt(high, 10))
		return err
	})
}

var recoveryTables = []string{"users", "user_emails", "account_policies", "signup_agreements", "management_events", "admin_transfers", "privacy_events", "closures", "portal_apps", "clients"}
