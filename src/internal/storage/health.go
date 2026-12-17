package storage

import (
	"context"
	"database/sql"
	"os"
)

// PoolStats 只返回池计数，禁止把 DSN、文件路径或数据库原始错误带入指标。
func (s *Store) PoolStats() (sql.DBStats, int64) {
	stats := s.db.Stats()
	if s.readers != nil && s.readers != s.db {
		r := s.readers.Stats()
		stats.InUse += r.InUse
		stats.WaitCount += r.WaitCount
		stats.WaitDuration += r.WaitDuration
	}
	var wal int64
	if s.sqlitePath != "" {
		if info, err := os.Stat(s.sqlitePath + "-wal"); err == nil {
			wal = info.Size()
		}
	}
	return stats, wal
}

// ProbeWrite 在独占实例内验证提交能力，不刷新任何账号或安全版本。只读诊断实例只检查读池。
func (s *Store) ProbeWrite(ctx context.Context) error {
	if s.readOnly {
		return nil
	}
	return s.WithTx(ctx, func(tx *Store) error {
		if _, err := tx.Exec(ctx, "INSERT INTO offline_guards(purpose,detail) VALUES('probe','temporary')"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM offline_guards WHERE purpose='probe'")
		return err
	})
}
