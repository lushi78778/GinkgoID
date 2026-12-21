package storage

// 实现实例与维护互斥锁：同一数据库同一时刻只允许一个服务实例或迁移程序占用。
// SQLite 使用数据文件旁的 flock 文件锁；MySQL 使用固定连接上的 GET_LOCK 命名锁。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

// Lock 表示已持有的实例或维护锁。Release 可重复调用，第二次为空操作。
type Lock struct {
	mu      sync.Mutex
	owner   *Store
	conn    *sql.Conn
	name    string
	checked time.Time
	release func() error
}

// Release 释放锁。进程异常退出时由操作系统或数据库连接断开自动释放。
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release == nil {
		return nil
	}
	release := l.release
	l.release = nil
	l.conn = nil
	return release()
}

// AcquireInstanceLock 供服务进程启动时占用实例锁，与迁移维护锁互斥。
func (s *Store) AcquireInstanceLock(ctx context.Context) (*Lock, error) {
	return s.acquireLock(ctx, "服务启动")
}

// acquireLock 获取数据库级互斥锁。purpose 只用于错误提示，不参与锁标识。
func (s *Store) acquireLock(ctx context.Context, purpose string) (*Lock, error) {
	if s.tx != nil {
		return nil, errors.New("事务内不能获取实例锁")
	}
	switch s.driver {
	case DriverSQLite:
		if s.sqlitePath == "" {
			return nil, errors.New("缺少 SQLite 路径，无法获取实例锁")
		}
		lockPath := s.sqlitePath + ".lock"
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("打开实例锁文件: %w", err)
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("%s被拒绝：另一个实例或迁移程序正在使用该数据库", purpose)
		}
		return &Lock{owner: s, release: func() error {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			return f.Close()
		}}, nil
	case DriverMySQL:
		if s.mysqlDBName == "" {
			return nil, errors.New("缺少数据库名，无法获取实例锁")
		}
		// 命名锁最长 64 字符，用库名摘要固定长度，避免长库名越界。
		sum := sha256.Sum256([]byte(s.mysqlDBName))
		name := "ginkgoid:instance:" + hex.EncodeToString(sum[:20])
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return nil, fmt.Errorf("获取 MySQL 维护连接: %w", err)
		}
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 0)", name).Scan(&got); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("获取 MySQL 命名锁: %w", err)
		}
		if !got.Valid || got.Int64 != 1 {
			_ = conn.Close()
			return nil, fmt.Errorf("%s被拒绝：另一个实例或迁移程序正在使用该数据库", purpose)
		}
		return &Lock{owner: s, conn: conn, name: name, release: func() error {
			relCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var released sql.NullInt64
			relErr := conn.QueryRowContext(relCtx, "SELECT RELEASE_LOCK(?)", name).Scan(&released)
			if relErr != nil || !released.Valid || released.Int64 != 1 {
				// 无法确认锁已释放时，物理连接不得回到池中。
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
				if relErr == nil {
					relErr = errors.New("维护锁已丢失")
				}
			}
			closeErr := conn.Close()
			return errors.Join(relErr, closeErr)
		}}, nil
	default:
		return nil, errors.New("不支持的存储驱动")
	}
}

// EngineVersion 返回当前引擎版本字符串，供启动与诊断记录。
func (s *Store) EngineVersion(ctx context.Context) (string, error) {
	switch s.driver {
	case DriverSQLite:
		return sqliteVersion(ctx, s)
	case DriverMySQL:
		return mysqlVersion(ctx, s)
	default:
		return "", errors.New("不支持的存储驱动")
	}
}

// OfflineStore 供串行离线命令使用，仅在持锁期间有效。MySQL 必须在持有
// 命名锁的同一连接上读写，连接断开后不能换用池中其他连接继续恢复或轮换。
func (l *Lock) OfflineStore() (*Store, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release == nil || l.owner == nil {
		return nil, errors.New("实例锁已关闭")
	}
	return l.bound(l.owner), nil
}

// bound 迁移中的元数据读取和 DDL 必须随同命名锁一起失效。禁止通过连接池自动重连继续迁移。
func (l *Lock) bound(st *Store) *Store {
	if l.conn == nil {
		return st
	}
	bound := *st
	bound.exec = l.conn
	return &bound
}

// Check 核对运行实例仍然持有锁。调用方不得在丢锁后继续提供服务。
func (l *Lock) Check(ctx context.Context) error {
	return l.CheckFresh(ctx, 0)
}

// CheckFresh 核对实例锁是否有效；maxAge > 0 时允许在极短窗口内复用最近一次远端探活结果，
// 避免高频请求在 MySQL 单连接上全局串行化。本地 Release 后会立即失效。
func (l *Lock) CheckFresh(ctx context.Context, maxAge time.Duration) error {
	if l == nil {
		return errors.New("实例锁已关闭")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release == nil {
		return errors.New("实例锁已关闭")
	}
	if l.conn == nil {
		return nil
	}
	if maxAge > 0 && !l.checked.IsZero() && time.Since(l.checked) < maxAge {
		return nil
	}
	// 主动探测一旦失败，后续请求不得复用此前的成功结果。
	l.checked = time.Time{}
	var ok bool
	if err := l.conn.QueryRowContext(ctx, "SELECT COALESCE(IS_USED_LOCK(?)=CONNECTION_ID(),0)", l.name).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errors.New("实例锁已丢失")
	}
	l.checked = time.Now()
	return nil
}
