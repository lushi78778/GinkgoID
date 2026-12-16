package storage

// 读取配置指向的只读文件，并校验普通文件类型、权限与大小上限。

import (
	"errors"
	"io"
	"os"
)

// readRestrictedFile 读取单个受限文件。secret 为真时要求其他用户不可访问且组最多只读。
func readRestrictedFile(path string, limit int64, secret bool) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("文件不可读")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("路径必须是普通文件")
	}
	if secret && info.Mode().Perm()&0o037 != 0 {
		return nil, errors.New("凭据文件不得允许其他用户访问，组权限最多只读")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("文件不可读")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("文件不可读")
	}
	if int64(len(data)) > limit {
		return nil, errors.New("文件超过大小上限")
	}
	return data, nil
}
