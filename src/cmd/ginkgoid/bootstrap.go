package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

// runBootstrap 仅在本地独占实例时签发或补发管理员引导票据，不提供重置已激活管理员的入口。
func runBootstrap(ctx context.Context, args []string, lookup func(string) (string, bool), out io.Writer) error {
	create := len(args) == 2 && args[0] == "create"
	if !create && (len(args) != 1 || args[0] != "reissue") {
		return errors.New("用法：bootstrap create 用户名 或 bootstrap reissue")
	}
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		return err
	}
	defer closeDB()
	var token string
	now := time.Now().Unix()
	if create {
		token, _, err = identity.BootstrapAdmin(ctx, rt.Store, nil, args[1], now)
	} else {
		token, err = identity.ReissueBootstrap(ctx, rt.Store, now)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, token)
	return err
}
