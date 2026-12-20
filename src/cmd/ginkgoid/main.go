// Command ginkgoid 是 GinkgoID 统一身份服务的服务端与本地运维 CLI 入口。
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
)

func main() {
	if err := runFromConfig(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ginkgoid: %v\n", err)
		os.Exit(1)
	}
}

func runFromConfig(args []string) error {
	if len(args) == 0 {
		return run(context.Background(), args, nil, os.Stdin, os.Stdout)
	}
	// 进程环境只在这里选择配置文件。下方传入的查值函数从该文件读取应用参数。
	path := os.Getenv("GINKGOID_CONFIG_FILE")
	if path == "" {
		path = ".env"
	}
	values, err := config.ReadFile(path)
	if err != nil {
		return err
	}
	return run(context.Background(), args, func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}, os.Stdin, os.Stdout)
}

func run(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("缺少子命令（支持 serve、healthcheck、bootstrap、init、migrate、doctor、backup、recover、mfa-rotate、site-app）")
	}
	switch args[0] {
	case "serve":
		if len(args) != 1 {
			return errors.New("serve 不接受额外参数")
		}
		return runCore(ctx, lookup)
	case "healthcheck":
		if len(args) > 1 {
			return fmt.Errorf("healthcheck 不接受多余参数: %v", args[1:])
		}
		return runHealthcheck(ctx, lookup)
	case "site-app":
		return runSiteApp(ctx, args[1:], lookup, stdin, stdout)
	case "bootstrap":
		return runBootstrap(ctx, args[1:], lookup, stdout)
	case "init":
		return runInit(ctx, args[1:], lookup, stdout)
	case "migrate":
		return runMigrate(ctx, args[1:], lookup, stdout)
	case "backup", "recover", "mfa-rotate":
		return runOffline(ctx, args, lookup, stdout)
	case "doctor":
		return runDoctor(ctx, args[1:], lookup, stdout)
	default:
		return fmt.Errorf("未知子命令 %q", args[0])
	}
}

func runHealthcheck(ctx context.Context, lookup func(string) (string, bool)) error {
	addr := ":8080"
	if v, ok := lookup("GINKGOID_LISTEN_ADDR"); ok && strings.TrimSpace(v) != "" {
		addr = strings.TrimSpace(v)
	}
	addr, err := healthcheckAddress(addr)
	if err != nil {
		return err
	}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, "http://"+addr+"/readyz", nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("健康检查请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("健康检查返回状态码 %d", resp.StatusCode)
	}
	return nil
}

func healthcheckAddress(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", fmt.Errorf("健康检查监听地址无效: %q", addr)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port), nil
}
