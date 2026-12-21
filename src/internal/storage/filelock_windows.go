package storage

import (
	"os"

	"golang.org/x/sys/windows"
)

// 所有实例锁定独立锁文件的第一个字节。即使锁文件为空，Windows 也允许锁定这个范围。
func tryExclusiveFileLock(f *os.File) error {
	var offset windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
}
