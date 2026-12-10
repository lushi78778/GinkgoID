package journal

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ReadSubjectNumber 在共享锁下读取独立发号记录，不存在时返回 (0, os.ErrNotExist)。
func (j *Journal) ReadSubjectNumber(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	path := j.path + ".subject-sequence"
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	const initialNumber = 66000
	last, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || last < initialNumber {
		return 0, errors.New("账号发号记录无效")
	}
	return last, nil
}

// ReserveSubjectNumber persists an allocated number before SQLite can commit.
// A gap is safe when a transaction fails. Reissuing a number after restore is not.
func (j *Journal) ReserveSubjectNumber(ctx context.Context, lastInDB int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	path := j.path + ".subject-sequence"
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	const initialNumber = 66000
	last := int64(initialNumber)
	data, err := os.ReadFile(path)
	if err == nil {
		last, err = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		if err != nil || last < initialNumber {
			return 0, errors.New("账号发号记录无效")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if last < lastInDB {
		return 0, errors.New("账号发号记录早于数据库，请恢复最新的独立发号记录")
	}
	if last == math.MaxInt64 {
		return 0, errors.New("账号标识号段已用尽")
	}
	next := last + 1
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".subject-sequence-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := fmt.Fprintln(f, next); err != nil {
		return 0, err
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return 0, err
	}
	if err := syncDir(dir); err != nil {
		return 0, err
	}
	return next, nil
}
