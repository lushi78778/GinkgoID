// Command ginkgoid 是 GinkgoID 统一身份服务的服务端与本地运维 CLI 入口。
package main

// 应用的装配入口。这里按子命令区分 HTTP 服务、健康探测和管理维护操作。
// 先校验配置并装配存储、签名和服务，再启动路由、周期清理和关闭流程。浏览器功能从 router.New 继续读。

import (
	"bufio"
	"context"
	"crypto/rsa"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/controller"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/journal"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/router"
	"github.com/lushi78778/GinkgoID/src/internal/service"
	"github.com/lushi78778/GinkgoID/src/web"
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
		return errors.New("缺少子命令（支持 serve、healthcheck、bootstrap、init、migrate、doctor、backup、recover、mfa-rotate、admin、user、maintenance）")
	}
	driver, hasDriver := lookup("GINKGOID_DB_DRIVER")
	if hasDriver && (args[0] == "admin" || args[0] == "user" || args[0] == "maintenance") {
		return errors.New("2.0 配置禁止调用旧版管理命令")
	}
	switch args[0] {
	case "serve":
		if hasDriver {
			if len(args) != 1 || strings.TrimSpace(driver) == "" {
				return errors.New("2.0 服务需要显式数据库类型，不接受旧版参数")
			}
			return runCore(ctx, lookup)
		}
		validation := len(args) == 2 && args[1] == "--restore-validation"
		if len(args) > 1 && !validation {
			return fmt.Errorf("serve 参数无效: %v", args[1:])
		}
		return runServe(ctx, lookup, validation)
	case "healthcheck":
		if len(args) > 1 {
			return fmt.Errorf("healthcheck 不接受多余参数: %v", args[1:])
		}
		return runHealthcheck(ctx, lookup)
	case "admin":
		return runAdminCLI(ctx, args[1:], lookup, stdin, stdout)
	case "user":
		return runUserCLI(ctx, args[1:], lookup, stdin, stdout)
	case "maintenance":
		return runMaintenanceCLI(ctx, args[1:], lookup, stdout)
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

func runServe(parentCtx context.Context, lookup func(string) (string, bool), restoreValidation bool) error {
	cfg, err := config.Load(lookup, true)
	if err != nil {
		return fmt.Errorf("加载配置: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))

	signingKey, jwks, err := loadSigningKeys(cfg.SigningKeyPEM, cfg.JWKSExtraPEMs)
	if err != nil {
		return err
	}
	smtpMailer, err := mailer.New(mailer.Config{
		Addr:     cfg.SMTPAddr,
		Username: cfg.SMTPUser,
		Password: cfg.SMTPPassword,
		From:     cfg.SMTPFrom,
	})
	if err != nil {
		return fmt.Errorf("初始化 SMTP 客户端: %w", err)
	}
	var fallbackMail service.MailSender
	primaryIsAliyun := cfg.SMTPProvider == "aliyun"
	if cfg.SMTPResendFrom != "" {
		fallbackMail = smtpMailer.Send
		smtpMailer, err = mailer.New(mailer.Config{
			Addr:     cfg.SMTPResendAddr,
			Username: "resend",
			Password: cfg.SMTPResendPassword,
			From:     cfg.SMTPResendFrom,
		})
		if err != nil {
			return fmt.Errorf("初始化 Resend SMTP 客户端: %w", err)
		}
		primaryIsAliyun = false
	}
	privJournal, err := journal.Open(cfg.PrivacyJournalPath)
	if err != nil {
		return err
	}

	st, err := dao.Open(parentCtx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		_ = st.Close(closeCtx)
	}()

	sqliteVer, err := st.SQLiteVersion(parentCtx)
	if err != nil {
		return err
	}
	logger.Info("已连接 SQLite WAL 数据库", "sqlite_version", sqliteVer)

	if err := st.Initialize(parentCtx); err != nil {
		return err
	}
	pendingReview, err := st.RestoreReviewPending(parentCtx)
	if err != nil {
		return fmt.Errorf("检查恢复验收状态: %w", err)
	}
	if pendingReview && !restoreValidation {
		return errors.New("恢复库尚待验收，请保持入口隔离并按恢复手册验证后运行 maintenance confirm-restore")
	}
	if restoreValidation {
		if !pendingReview {
			return errors.New("当前数据库没有待验收的恢复记录")
		}
		logger.Warn("正在运行恢复验收实例，请保持生产入口隔离")
	}

	svcs, err := service.NewServices(parentCtx, st, service.Options{
		External:             cfg.External,
		Issuer:               cfg.Issuer,
		TermsVersion:         cfg.TermsVersion,
		PrivacyPolicyVersion: cfg.PrivacyPolicyVersion,
		AllowRegistration:    cfg.AllowRegistration,
		EnableOfflineAccess:  cfg.EnableOfflineAccess,
		RequireNonce:         true,
		BcryptCost:           cfg.BcryptCost,
		BcryptMaxConcurrency: cfg.BcryptMaxConcurrency,
		RegisterLimit:        cfg.RegisterLimit,
		RegisterWindowSec:    cfg.RegisterWindowSec,
		LoginLimit:           cfg.LoginLimit,
		LoginWindowSec:       cfg.LoginWindowSec,
		EmailMode:            cfg.EmailMode,
		AllowedEmailDomains:  cfg.AllowedEmailDomains,
		RPRedirectHosts:      cfg.RPRedirectHosts,
		SigningKey:           signingKey,
		PrivacyKeys:          cfg.PrivacyKeys,
		EmailHMACKey:         cfg.EmailHMACKey,
		Journal:              privJournal,
		SendMail:             smtpMailer.Send,
		SendFallbackMail:     fallbackMail,
		PrimaryMailIsAliyun:  primaryIsAliyun,
		MailDailyLimit:       cfg.MailDailyLimit,
		AliyunMailDailyLimit: cfg.AliyunMailDailyLimit,
		AliyunMailTotalLimit: cfg.AliyunMailTotalLimit,
		Logger:               logger,
	})
	if err != nil {
		return err
	}
	if err := svcs.Maintenance.RunStartupChecks(parentCtx); err != nil {
		return err
	}

	h, err := controller.New(controller.Config{
		Issuer:               cfg.Issuer,
		DemoURL:              cfg.DemoURL,
		ICPRecordNumber:      cfg.ICPRecordNumber,
		PSBRecordNumber:      cfg.PSBRecordNumber,
		TermsVersion:         cfg.TermsVersion,
		PrivacyPolicyVersion: cfg.PrivacyPolicyVersion,
		PrivacyController:    cfg.PrivacyController,
		PrivacyContactEmail:  cfg.PrivacyContactEmail,
		LegalEffectiveDate:   cfg.LegalEffectiveDate,
		PrivacyStorage:       cfg.PrivacyStorage,
		PrivacyMailDelivery:  cfg.PrivacyMailDelivery,
		PrivacyDistribution:  cfg.PrivacyDistribution,
		AllowRegistration:    cfg.AllowRegistration,
		EnableOfflineAccess:  cfg.EnableOfflineAccess,
		TrustedProxyCIDRs:    cfg.TrustedProxyCIDRs,
		JWKS:                 jwks,
		Services:             svcs,
		WebFS:                web.FS,
		Logger:               logger,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router.New(h),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	if len(cfg.TrustedProxyCIDRs) == 0 {
		logger.Warn("未配置 GINKGOID_TRUSTED_PROXY_CIDRS，所有请求均按直连 IP 计算限流")
	}

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 启动后先执行一次清理，随后每 10 分钟执行一次过期凭据与墓碑清理。
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		runOnce := func() {
			if err := svcs.Maintenance.RunCleanup(ctx); err != nil && !errors.Is(err, context.Canceled) {
				logger.Error("周期清理失败", "err", err)
			}
		}
		runOnce()
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("GinkgoID 开始监听", "addr", cfg.ListenAddr, "issuer", cfg.Issuer)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		stop()
		<-cleanupDone
		return err
	case <-ctx.Done():
		logger.Info("收到退出信号，开始优雅停机")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		shutErr := srv.Shutdown(shutCtx)
		<-cleanupDone
		return shutErr
	}
}

func openCLIServices(ctx context.Context, lookup func(string) (string, bool)) (*dao.Store, *service.Services, error) {
	cfg, err := config.Load(lookup, false)
	if err != nil {
		return nil, nil, fmt.Errorf("加载 CLI 配置: %w", err)
	}
	privJournal, err := journal.Open(cfg.PrivacyJournalPath)
	if err != nil {
		return nil, nil, err
	}
	st, err := dao.Open(ctx, cfg.DBPath)
	if err != nil {
		return nil, nil, err
	}
	if err := st.Initialize(ctx); err != nil {
		_ = st.Close(context.Background())
		return nil, nil, err
	}
	// 运维入口不提供验证码服务，使用独立用途密钥，不能签发 HTTP 服务接受的验证码。
	cliKey := model.DerivePrivacyMAC(cfg.PrivacyKeys.Keys[cfg.PrivacyKeys.Active], "cli-only", "no-mail")
	svcs, err := service.NewServices(ctx, st, service.Options{
		EmailHMACKey:         cliKey[:],
		TermsVersion:         cfg.TermsVersion,
		PrivacyPolicyVersion: cfg.PrivacyPolicyVersion,
		BcryptCost:           cfg.BcryptCost,
		BcryptMaxConcurrency: cfg.BcryptMaxConcurrency,
		EmailMode:            cfg.EmailMode,
		AllowedEmailDomains:  cfg.AllowedEmailDomains,
		PrivacyKeys:          cfg.PrivacyKeys,
		Journal:              privJournal,
		Logger:               slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		_ = st.Close(context.Background())
		return nil, nil, err
	}
	return st, svcs, nil
}

func runAdminCLI(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("admin 需要子命令（bootstrap 或 transfer）")
	}
	switch args[0] {
	case "bootstrap":
		fs := flag.NewFlagSet("admin bootstrap", flag.ContinueOnError)
		username := fs.String("username", "", "初始管理员用户名")
		pwStdin := fs.Bool("password-stdin", false, "从 stdin 读取密码")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("admin bootstrap 不接受多余参数: %v", fs.Args())
		}
		if !*pwStdin {
			return errors.New("必须指定 --password-stdin 以避免密码进入命令参数")
		}
		pw, err := readPasswordStdin(stdin)
		if err != nil {
			return err
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Account.BootstrapAdmin(ctx, service.BootstrapInput{Username: *username, Password: pw}); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "管理员初始化成功，请通过浏览器完成邮箱验证后再登录管理端。")
		return nil

	case "transfer":
		fs := flag.NewFlagSet("admin transfer", flag.ContinueOnError)
		fromSub := fs.String("from-subject", "", "原管理员公开 subject")
		toSub := fs.String("to-subject", "", "新管理员公开 subject")
		actionID := fs.String("action-id", "", "本次交接操作编号")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("admin transfer 不接受多余参数: %v", fs.Args())
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Account.TransferAdmin(ctx, service.TransferAdminInput{
			FromSubject: *fromSub,
			ToSubject:   *toSub,
			ActionID:    *actionID,
		}); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "管理员权限交接完成，双方旧会话及派生凭据已撤销。")
		return nil

	default:
		return fmt.Errorf("未知 admin 子命令 %q", args[0])
	}
}

func runUserCLI(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("user 需要子命令（create、reset-password、revoke-sessions、disable、revoke-rp 或 delete）")
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("user create", flag.ContinueOnError)
		username := fs.String("username", "", "用户名")
		pwStdin := fs.Bool("password-stdin", false, "从 stdin 读取密码")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("user create 不接受多余参数: %v", fs.Args())
		}
		if !*pwStdin {
			return errors.New("必须指定 --password-stdin")
		}
		pw, err := readPasswordStdin(stdin)
		if err != nil {
			return err
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		sub, err := svcs.Account.CreateUser(ctx, service.CreateUserInput{Username: *username, Password: pw})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "账户创建成功，subject=%s（用户须验证邮箱后正式使用）。\n", sub)
		return nil

	case "reset-password":
		fs := flag.NewFlagSet("user reset-password", flag.ContinueOnError)
		username := fs.String("username", "", "用户名")
		pwStdin := fs.Bool("password-stdin", false, "从 stdin 读取新密码")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("user reset-password 不接受多余参数: %v", fs.Args())
		}
		if !*pwStdin {
			return errors.New("必须指定 --password-stdin")
		}
		pw, err := readPasswordStdin(stdin)
		if err != nil {
			return err
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Account.ResetPassword(ctx, *username, pw); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "密码已重置，全部会话及派生凭据已撤销。")
		return nil

	case "revoke-sessions":
		fs := flag.NewFlagSet("user revoke-sessions", flag.ContinueOnError)
		username := fs.String("username", "", "用户名")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("user revoke-sessions 不接受多余参数: %v", fs.Args())
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Account.RevokeUserSessions(ctx, *username); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "已撤销该用户全部会话及派生凭据。")
		return nil

	case "set-shared":
		fs := flag.NewFlagSet("user set-shared", flag.ContinueOnError)
		sub := fs.String("subject", "", "专用共享账号编号")
		clients := fs.String("clients", "", "以逗号分隔的完整白名单，留空拒绝全部 RP")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *sub == "" {
			return errors.New("请提供 --subject")
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		var ids []string
		if *clients != "" {
			ids = strings.Split(*clients, ",")
		}
		return svcs.Account.SetSharedPolicy(ctx, *sub, ids)
	case "disable":
		fs := flag.NewFlagSet("user disable", flag.ContinueOnError)
		username := fs.String("username", "", "用户名")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("user disable 不接受多余参数: %v", fs.Args())
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Account.DisableUser(ctx, *username); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "已停用该账户并撤销全部凭据。")
		return nil

	case "revoke-rp":
		fs := flag.NewFlagSet("user revoke-rp", flag.ContinueOnError)
		subject := fs.String("subject", "", "用户公开 subject")
		clientID := fs.String("client-id", "", "目标 RP client_id")
		reqID := fs.String("request-id", "", "人工办理编号")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("user revoke-rp 不接受多余参数: %v", fs.Args())
		}
		if *subject == "" || *clientID == "" || *reqID == "" {
			return errors.New("必须同时提供 --subject、--client-id 与 --request-id")
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Authorization.RevokeClientConsent(ctx, service.RevokeConsentInput{
			Subject:   *subject,
			ClientID:  *clientID,
			RequestID: *reqID,
		}); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "已撤回指定 RP 授权并记录撤回证据。")
		return nil

	case "delete":
		fs := flag.NewFlagSet("user delete", flag.ContinueOnError)
		subject := fs.String("subject", "", "用户公开 subject")
		reqID := fs.String("request-id", "", "注销办理编号")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("user delete 不接受多余参数: %v", fs.Args())
		}
		st, svcs, err := openCLIServices(ctx, lookup)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close(context.Background()) }()
		if err := svcs.Account.DeleteUser(ctx, service.DeleteUserInput{
			Subject:   *subject,
			RequestID: *reqID,
		}); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "账户注销清理已完成并写入处置日志。")
		return nil

	default:
		return fmt.Errorf("未知 user 子命令 %q", args[0])
	}
}

func runMaintenanceCLI(ctx context.Context, args []string, lookup func(string) (string, bool), stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("maintenance 需要子命令")
	}
	switch args[0] {
	case "check-admin-transfers":
		if len(args) != 1 {
			return errors.New("check-admin-transfers 不接受参数")
		}
		cfg, err := config.Load(lookup, false)
		if err != nil {
			return err
		}
		j, err := journal.Open(cfg.PrivacyJournalPath)
		if err != nil {
			return err
		}
		// 绕过常规 CLI 初始化，避免诊断时迁移数据库或修改日志。
		st, err := dao.OpenReadOnly(cfg.DBPath)
		if err != nil {
			return err
		}
		defer st.Close(context.Background())
		report, err := service.CheckAdminTransfers(ctx, st, service.Options{PrivacyKeys: cfg.PrivacyKeys, Journal: j})
		_, writeErr := fmt.Fprintf(stdout, "交接核对：待核对 %d，已完成 %d，已回滚 %d，角色或版本冲突 %d，主体缺失 %d\n", report.Pending, report.Completed, report.Aborted, report.Conflicts, report.Missing)
		return errors.Join(err, writeErr)
	case "restore-backup", "confirm-restore", "invalidate-credentials", "migrate-test-subject", "reset-rate-limits":
	default:
		return fmt.Errorf("未知 maintenance 子命令 %q", args[0])
	}
	var username, reviewID string
	if args[0] == "migrate-test-subject" {
		fs := flag.NewFlagSet("maintenance migrate-test-subject", flag.ContinueOnError)
		fs.StringVar(&username, "username", "", "待迁移的既有测试账号用户名")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if username == "" || fs.NArg() != 0 {
			return errors.New("请用 --username 指定一个已有测试账号")
		}
	} else if args[0] == "confirm-restore" {
		fs := flag.NewFlagSet("maintenance confirm-restore", flag.ContinueOnError)
		fs.StringVar(&reviewID, "review-id", "", "已完成的隔离恢复验收记录编号")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if reviewID == "" || len(reviewID) > 128 || !model.IsValidNQCHAR(reviewID) || fs.NArg() != 0 {
			return errors.New("请用 --review-id 指定无空白的恢复验收记录编号，最长 128 字节")
		}
	} else if len(args) != 1 {
		return fmt.Errorf("%s 不接收参数", args[0])
	}
	st, svcs, err := openCLIServices(ctx, lookup)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close(context.Background()) }()
	if args[0] == "reset-rate-limits" {
		n, err := svcs.Maintenance.ResetRateLimits(ctx)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "已清除 %d 条应用限流计数。\n", n)
		return nil
	}
	if args[0] == "restore-backup" {
		if err := svcs.Maintenance.RestoreBackup(ctx); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, "数据库恢复处置已完成。请保持入口隔离，完成核对和实际验证后运行 maintenance confirm-restore --review-id <验收记录编号>。")
		return nil
	}
	if args[0] == "confirm-restore" {
		n, err := st.ConfirmRestoreReview(ctx, reviewID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("没有待确认的恢复记录，或已用其他验收编号确认")
		}
		_, _ = fmt.Fprintln(stdout, "已登记恢复验收记录。请停止验收实例，再按恢复手册启动常规服务。")
		return nil
	}
	if args[0] == "migrate-test-subject" {
		subject, err := svcs.Account.MigrateTestSubject(ctx, username)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "测试账号当前 subject=%s。\n", subject)
		return nil
	}

	if err := svcs.Maintenance.InvalidateCredentials(ctx); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "已完成全量会话、授权码、令牌及在线同意失效处置。")
	return nil
}

func readPasswordStdin(r io.Reader) (string, error) {
	lr := io.LimitReader(r, 256)
	line, err := bufio.NewReader(lr).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("读取 stdin 密码: %w", err)
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" {
		return "", errors.New("stdin 密码不能为空")
	}
	return line, nil
}

func loadSigningKeys(privatePEM []byte, extraPEMs [][]byte) (*rsa.PrivateKey, oidc.JWKS, error) {
	privKey, err := oidc.ParseRSAPrivateKey(privatePEM)
	if err != nil {
		return nil, oidc.JWKS{}, fmt.Errorf("解析签名私钥: %w", err)
	}
	extras := make([]*rsa.PublicKey, 0, len(extraPEMs))
	for i, pem := range extraPEMs {
		pub, err := oidc.ParseRSAPublicKey(pem)
		if err != nil {
			return nil, oidc.JWKS{}, fmt.Errorf("解析第 %d 把额外公钥: %w", i+1, err)
		}
		extras = append(extras, pub)
	}
	jwks, err := oidc.BuildJWKS(&privKey.PublicKey, extras)
	if err != nil {
		return nil, oidc.JWKS{}, err
	}
	return privKey, jwks, nil
}
