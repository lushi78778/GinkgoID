package main

// 2.0 存储运维命令：init、migrate plan/apply 与 doctor。
// 只按配置选择 sqlite 或 mysql；诊断输出只包含脱敏摘要，不打印 DSN、密码、证书或绝对路径。

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// openCoreStore 加载核心配置并打开对应引擎。readOnly 为真时不创建数据库、不执行写事务。
func openCoreStore(ctx context.Context, lookup func(string) (string, bool), readOnly bool) (config.CoreConfig, *storage.Store, error) {
	core, err := config.LoadCore(lookup)
	if err != nil {
		return config.CoreConfig{}, nil, err
	}
	opts, err := storage.OptionsFromConfig(core.Storage)
	if err != nil {
		return config.CoreConfig{}, nil, err
	}
	var st *storage.Store
	if readOnly {
		st, err = storage.OpenReadOnly(ctx, opts)
	} else {
		st, err = storage.Open(ctx, opts)
	}
	if err != nil {
		return config.CoreConfig{}, nil, err
	}
	return core, st, nil
}

func runInit(ctx context.Context, args []string, lookup func(string) (string, bool), stdout io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("init 不接受参数: %v", args)
	}
	core, st, err := openCoreStore(ctx, lookup, false)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close(context.Background()) }()
	if err := storage.Init(ctx, st, core.Issuer, time.Now().UTC()); err != nil {
		return err
	}
	plan, err := storage.Plan(ctx, st)
	if err != nil {
		return err
	}
	version, err := st.EngineVersion(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "GinkgoID 2.0 基线初始化完成\n引擎: %s %s\n结构版本: %d\n站点 issuer: %s\n实例标识摘要: %s\n",
		plan.Driver, version, plan.Current, plan.InstanceIssuer, shortInstanceID(plan.InstanceID))
	return nil
}

func runMigrate(ctx context.Context, args []string, lookup func(string) (string, bool), stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("migrate 需要子命令（plan 或 apply）")
	}
	switch args[0] {
	case "plan":
		if len(args) != 1 {
			return fmt.Errorf("migrate plan 不接受参数: %v", args[1:])
		}
		return runMigratePlan(ctx, lookup, stdout)
	case "apply":
		if len(args) != 1 {
			return fmt.Errorf("migrate apply 不接受参数: %v", args[1:])
		}
		return runMigrateApply(ctx, lookup, stdout)
	default:
		return fmt.Errorf("未知 migrate 子命令 %q", args[0])
	}
}

func runMigratePlan(ctx context.Context, lookup func(string) (string, bool), stdout io.Writer) error {
	core, st, err := openCoreStore(ctx, lookup, true)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close(context.Background()) }()
	plan, err := storage.Plan(ctx, st)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "迁移计划")
	for _, line := range formatPlan(core.Issuer, plan) {
		_, _ = fmt.Fprintln(stdout, line)
	}
	if blocked, reason := planBlocked(core.Issuer, plan); blocked {
		return fmt.Errorf("迁移计划存在阻断项: %s", reason)
	}
	if len(plan.Pending) == 0 {
		_, _ = fmt.Fprintln(stdout, "结论: 无需迁移")
	} else {
		_, _ = fmt.Fprintf(stdout, "结论: 需应用 %d 项迁移，请在停止业务写入后运行 migrate apply\n", len(plan.Pending))
	}
	return nil
}

func runMigrateApply(ctx context.Context, lookup func(string) (string, bool), stdout io.Writer) error {
	core, st, err := openCoreStore(ctx, lookup, false)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close(context.Background()) }()
	before, err := storage.Plan(ctx, st)
	if err != nil {
		return err
	}
	if !before.Initialized {
		return errors.New("数据库尚未初始化，请先运行 init")
	}
	if err := storage.Apply(ctx, st, core.Issuer, time.Now().UTC()); err != nil {
		return err
	}
	after, err := storage.Plan(ctx, st)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "迁移完成: 引擎 %s，版本 %d → %d，应用 %d 项\n",
		after.Driver, before.Current, after.Current, len(before.Pending))
	return nil
}

func runDoctor(ctx context.Context, args []string, lookup func(string) (string, bool), stdout io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("doctor 不接受参数: %v", args)
	}
	core, st, err := openCoreStore(ctx, lookup, true)
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "GinkgoID 2.0 诊断\n配置: 存储=%s\n状态: 不可用\n原因: %v\n建议: 核对配置与数据库文件后重试，首次安装请运行 init\n", core.Storage.Summary(), err)
		return err
	}
	defer func() { _ = st.Close(context.Background()) }()
	version, err := st.EngineVersion(ctx)
	if err != nil {
		return err
	}
	plan, err := storage.Plan(ctx, st)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "GinkgoID 2.0 诊断")
	_, _ = fmt.Fprintf(stdout, "配置: issuer=%s 存储=%s\n", core.Issuer, core.Storage.Summary())
	_, _ = fmt.Fprintf(stdout, "引擎: %s %s\n", plan.Driver, version)
	for _, line := range formatPlan(core.Issuer, plan) {
		_, _ = fmt.Fprintln(stdout, line)
	}
	var problems []string
	if blocked, reason := planBlocked(core.Issuer, plan); blocked {
		problems = append(problems, reason)
	}
	if plan.Initialized && len(plan.Pending) == 0 {
		if err := storage.VerifyStructure(ctx, st); err != nil {
			_, _ = fmt.Fprintf(stdout, "结构校验: 未通过 - %v\n", err)
			problems = append(problems, err.Error())
		} else {
			_, _ = fmt.Fprintln(stdout, "结构校验: 通过")
			if err := identity.CheckOfflineState(ctx, st, offlineKey(lookup, "GINKGOID_MFA_KEY_B64"), ""); err != nil {
				const reason = "离线维护或恢复隔离未解除，请检查轮换状态和当前密钥"
				_, _ = fmt.Fprintln(stdout, reason)
				problems = append(problems, reason)
			}
			var pending, expired int64
			if err := st.QueryRow(ctx, "SELECT (SELECT COUNT(*) FROM privacy_outbox WHERE available_at<=?),(SELECT COUNT(*) FROM closures WHERE due_at<=?)", time.Now().Unix(), time.Now().Unix()).Scan(&pending, &expired); err != nil {
				problems = append(problems, "治理任务检查失败")
			} else {
				fmt.Fprintf(stdout, "待投递隐私通知 %d，到期注销 %d\n", pending, expired)
			}

		}
	}
	if len(problems) > 0 {
		_, _ = fmt.Fprintln(stdout, "结论: 存在阻断项，当前数据库不应开放服务")
		return fmt.Errorf("doctor 发现阻断项: %s", strings.Join(problems, "；"))
	}
	_, _ = fmt.Fprintln(stdout, "结论: 可以提供服务")
	return nil
}

// formatPlan 生成与引擎无关的脱敏计划描述。
func formatPlan(issuer string, plan storage.MigratePlan) []string {
	lines := []string{
		fmt.Sprintf("引擎: %s", plan.Driver),
		fmt.Sprintf("当前版本: %d（目标 %d）", plan.Current, plan.Latest),
	}
	if !plan.Initialized {
		lines = append(lines, "数据库状态: 未初始化")
		if len(plan.ForeignTables) > 0 {
			lines = append(lines, "已有表: "+strings.Join(plan.ForeignTables, ", ")+"（拒绝自动初始化或覆盖）")
		}
	} else {
		lines = append(lines, "数据库状态: 已初始化")
	}
	if len(plan.Pending) == 0 {
		lines = append(lines, "待应用迁移: 无")
	} else {
		names := make([]string, 0, len(plan.Pending))
		for _, m := range plan.Pending {
			names = append(names, fmt.Sprintf("%d_%s", m.Version, m.Name))
		}
		lines = append(lines, "待应用迁移: "+strings.Join(names, ", "))
	}
	lines = append(lines, "校验和不一致: "+formatVersions(plan.ChecksumMismatch))
	lines = append(lines, "未完成迁移: "+formatVersions(plan.Interrupted))
	lines = append(lines, "更高版本记录: "+formatVersions(plan.Unknown))
	if plan.InstanceIssuer == "" {
		lines = append(lines, "站点标识: 未登记")
	} else if plan.InstanceIssuer == issuer {
		lines = append(lines, "站点标识: 与配置 issuer 一致（摘要 "+shortInstanceID(plan.InstanceID)+"）")
	} else {
		lines = append(lines, "站点标识: 与配置 issuer 不一致")
	}
	return lines
}

func formatVersions(versions []int) string {
	if len(versions) == 0 {
		return "无"
	}
	parts := make([]string, len(versions))
	for i, v := range versions {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ", ")
}

// planBlocked 判断计划是否存在需要人工处理、不能直接开放服务的阻断项。
func planBlocked(issuer string, plan storage.MigratePlan) (bool, string) {
	switch {
	case !plan.Initialized && len(plan.ForeignTables) > 0:
		return true, "数据库不是空库且未初始化，拒绝自动处理"
	case !plan.Initialized:
		return true, "数据库尚未初始化"
	case len(plan.Interrupted) > 0:
		return true, "存在未完成迁移，需核对结构后人工处理"
	case len(plan.ChecksumMismatch) > 0:
		return true, "已应用迁移的校验和与当前程序不一致"
	case len(plan.Unknown) > 0:
		return true, "数据库版本高于当前程序"
	case plan.InstanceIssuer == "" || len(plan.InstanceID) != 16:
		return true, "缺少完整实例标识"
	case plan.InstanceIssuer != issuer:
		return true, "配置 issuer 与数据库站点标识不一致"
	}
	return false, ""
}

func shortInstanceID(id []byte) string {
	if len(id) == 0 {
		return "未登记"
	}
	return hex.EncodeToString(id[:min(len(id), 8)])
}
