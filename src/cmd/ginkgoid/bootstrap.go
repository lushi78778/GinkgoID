package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

// runBootstrap 仅在本地独占实例时签发引导或恢复批准票据，不直接重置管理员凭据。
func runBootstrap(ctx context.Context, args []string, lookup func(string) (string, bool), out io.Writer) error {
	create := len(args) == 2 && args[0] == "create"
	recoverAdmin := len(args) == 3 && args[0] == "approve-recovery" && args[2] == "--confirm" && identity.ValidateSubject(args[1])
	if !create && !recoverAdmin && (len(args) != 1 || args[0] != "reissue") {
		return errors.New("用法：bootstrap create 用户名、bootstrap reissue 或 bootstrap approve-recovery 主体标识 --confirm")
	}
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		return err
	}
	defer closeDB()
	var token string
	now := time.Now().Unix()
	if recoverAdmin {
		token, err = identity.ApproveAdminRecovery(ctx, rt.Store, args[1], now)
	} else if create {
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
