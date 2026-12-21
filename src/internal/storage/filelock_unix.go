//go:build darwin || linux || dragonfly || freebsd || netbsd || openbsd

package storage

import (
	"os"
	"syscall"
)

// 锁文件句柄保持打开，关闭时由操作系统释放锁。
func tryExclusiveFileLock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
