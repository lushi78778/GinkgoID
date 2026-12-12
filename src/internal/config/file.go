package config

// 读取项目配置文件，先检查文件类型与权限，再解析为键值表。
// main 选择配置文件并从这张表查询运行参数，解析过程不会修改进程环境。

import (
	"fmt"
	"os"

	"github.com/joho/godotenv"
)

// ReadFile 读取一份只允许属主及受控组访问的项目配置，内容不会写入进程环境。
func ReadFile(path string) (map[string]string, error) {
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("配置 %q 必须是普通文件", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开配置文件: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("检查配置文件: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o037 != 0 {
		return nil, fmt.Errorf("配置 %q 必须是普通文件，且其他用户不得访问，组权限最多只读", path)
	}
	values, err := godotenv.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("配置 %q 格式无效", path)
	}
	return values, nil
}
