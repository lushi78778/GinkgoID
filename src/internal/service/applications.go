package service

// 管理 RP 申请从草稿到域名通过、领取凭据和后续运营的状态。
// DNS 查询可能较慢，放在写事务之外。写入时重新比对申请材料和状态，避免把旧查询结果用在新申请上。

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const maxPendingApplicationsPerUser = 10

// ErrApplicationNotFound 表示申请不存在或当前账号无权查看它。
var ErrApplicationNotFound = errors.New("应用申请不存在")

// ErrApplicationState 表示当前审批或凭据状态已不允许本次操作。
var ErrApplicationState = errors.New("应用状态已变更")

// ErrDomainUnverified 表示 DNS 中还没有相符的 TXT 记录。
var ErrDomainUnverified = errors.New("域名 TXT 核验未通过")

// ErrDomainLookup 表示解析器暂不可用，可以稍后重试。
var ErrDomainLookup = errors.New("暂时无法查询域名 TXT 记录")

// ApplicationService 处理普通用户的接入申请、管理员审核及申请人的凭据管理。
type ApplicationService struct {
	rt *sharedRuntime
}

// ListMine 返回当前已验证邮箱账号提交的申请。
func (s *ApplicationService) ListMine(ctx context.Context, session, browser string) ([]model.ClientApplication, error) {
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false)
	if err != nil {
		return nil, err
	}
	if !user.Policy.Personal() {
		return nil, ErrForbidden
	}
	return s.rt.root.ListClientApplications(ctx, &user.ID)
}

// ListForReview 返回管理员有权审核的接入申请，不包含任何客户端密钥。
func (s *ApplicationService) ListForReview(ctx context.Context, actor AdminActor) ([]model.ClientApplication, error) {
	if _, _, err := s.rt.verifyAdminInTx(ctx, s.rt.root, actor, s.rt.nowUnix()); err != nil {
		return nil, err
	}
	return s.rt.root.ListClientApplications(ctx, nil)
}

// SaveDraft 校验申请表，并将待核验的草稿绑定到已验证邮箱的申请人。
func (s *ApplicationService) SaveDraft(ctx context.Context, session, browser string, app model.ClientApplication) error {
	app.Name = strings.TrimSpace(app.Name)
	app.Purpose = strings.TrimSpace(app.Purpose)
	app.Contact = strings.TrimSpace(app.Contact)
	app.PrivacyPolicyURL = strings.TrimSpace(app.PrivacyPolicyURL)
	app.ResponsibleName = strings.TrimSpace(app.ResponsibleName)
	app.ICPRecordNumber = strings.TrimSpace(app.ICPRecordNumber)
	app.PSBRecordNumber = strings.TrimSpace(app.PSBRecordNumber)
	app.ProcessingAddress = strings.TrimSpace(app.ProcessingAddress)
	if app.Name == "" || len(app.Name) > 128 || app.Purpose == "" || len(app.Purpose) > 512 ||
		app.Contact == "" || len(app.Contact) > 256 || app.PrivacyPolicyURL == "" ||
		app.ResponsibleName == "" || len(app.ResponsibleName) > 128 ||
		app.ICPRecordNumber == "" || len(app.ICPRecordNumber) > 128 ||
		app.PSBRecordNumber == "" || len(app.PSBRecordNumber) > 128 ||
		app.ProcessingAddress == "" || len(app.ProcessingAddress) > 512 ||
		(app.Scope != "openid" && app.Scope != "openid profile") {
		return ErrInvalidInput
	}
	domain, err := model.NormalizeDNSName(strings.TrimSpace(app.Domain))
	if err != nil {
		return ErrInvalidInput
	}
	app.Domain = domain
	if len(app.DNSRecordName()) > 253 {
		return ErrInvalidInput
	}
	if err := s.validateApplicationURIs(app); err != nil {
		return err
	}
	_, preUser, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false)
	if err != nil {
		return err
	}
	if err := s.rt.checkRateLimit(ctx, "application-draft", strconv.FormatInt(preUser.ID, 10), 20, 3600); err != nil {
		return err
	}
	id, err := s.rt.randBase64URL(16)
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, now, false)
		if err != nil {
			return err
		}
		if err := s.requireDeveloper(ctx, tx, user); err != nil {
			return err
		}
		// 在同一事务替换本人待核验草稿。新 ID 同时换发 TXT，旧页面和并发核验都无法复用旧证明。
		if app.ID != "" {
			old, err := tx.ClientApplicationByID(ctx, app.ID)
			if errors.Is(err, dao.ErrNotFound) || (err == nil && old.ApplicantID != user.ID) {
				return ErrApplicationNotFound
			}
			if err != nil {
				return err
			}
			if old.Status != "pending" || !unclaimedApplication(old) {
				return ErrApplicationState
			}
			if err := tx.DeleteUnclaimedClientApplication(ctx, old.ID, user.ID); err != nil {
				return err
			}
		}
		pendingCount, err := tx.CountPendingClientApplications(ctx, user.ID)
		if err != nil {
			return err
		}
		if pendingCount >= maxPendingApplicationsPerUser {
			return ErrApplicationState
		}
		occupied, err := tx.ActiveDomainOccupied(ctx, app.Domain)
		if err != nil {
			return err
		}
		if occupied {
			return ErrApplicationState
		}
		app.ID = id
		app.ApplicantID = user.ID
		app.CreatedAt = now
		if err := tx.InsertClientApplication(ctx, app); err != nil {
			return err
		}
		s.rt.opts.Logger.Info("审计: 开发者保存站点接入草稿", "user_id", user.ID, "application_id", app.ID, "domain", app.Domain)
		return nil
	})
}

func (s *ApplicationService) validateApplicationURIs(app model.ClientApplication) error {
	if err := model.ValidateRedirectURIs(app.RedirectURIs, s.rt.opts.RPRedirectHosts); err != nil {
		return ErrInvalidInput
	}
	if !redirectsMatchDomain(app.RedirectURIs, app.Domain) {
		return ErrInvalidInput
	}
	if validateDisplayURL(app.PrivacyPolicyURL, true) != nil {
		return ErrInvalidInput
	}
	return nil
}

// VerifyDomain 核验精确域名的 TXT，随后在写事务内自动批准申请。
func (s *ApplicationService) VerifyDomain(ctx context.Context, session, browser, id string) error {
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false)
	if err != nil {
		return err
	}
	if err := s.requireDeveloper(ctx, s.rt.root, user); err != nil {
		return err
	}
	app, err := s.rt.root.ClientApplicationByID(ctx, id)
	if errors.Is(err, dao.ErrNotFound) || (err == nil && app.ApplicantID != user.ID) {
		return ErrApplicationNotFound
	}
	if err != nil {
		return err
	}
	if app.Status == "approved" && app.ClientID != "" {
		return nil
	}
	if !unclaimedApplication(app) {
		return ErrApplicationState
	}
	// 网络查询可能超时。先在事务外取得 DNS 结果，随后在事务内重新读取申请并核对这份证明的对象。
	if err := s.verifyApplicationTXT(ctx, app); err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, now, false)
		if err != nil {
			return err
		}
		if err := s.requireDeveloper(ctx, tx, user); err != nil {
			return err
		}
		current, err := tx.ClientApplicationByID(ctx, id)
		if errors.Is(err, dao.ErrNotFound) || (err == nil && current.ApplicantID != user.ID) {
			return ErrApplicationNotFound
		}
		if err != nil {
			return err
		}
		if current.Status == "approved" && current.ClientID != "" {
			return nil
		}
		if !unclaimedApplication(current) || !sameApplicationTXT(current, app) {
			return ErrApplicationState
		}
		occupied, err := tx.ActiveDomainOccupied(ctx, current.Domain)
		if err != nil {
			return err
		}
		if occupied {
			return ErrApplicationState
		}
		if err := s.validateApplicationURIs(current); err != nil {
			return err
		}
		if err := tx.ApproveVerifiedApplication(ctx, id, user.ID, now); err != nil {
			return err
		}
		s.rt.opts.Logger.Info("审计: 站点域名 DNS 核验通过并自动批准", "user_id", user.ID, "application_id", id, "domain", current.Domain)
		return nil
	})
}

func (s *ApplicationService) verifyApplicationTXT(ctx context.Context, app model.ClientApplication) error {
	if err := s.rt.checkRateLimit(ctx, "application-dns", strconv.FormatInt(app.ApplicantID, 10), s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return err
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	txt, err := s.rt.opts.LookupTXT(dnsCtx, app.DNSRecordName()+".")
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return ErrDomainUnverified
	}
	if err != nil {
		return ErrDomainLookup
	}
	if !slices.Contains(txt, app.DNSRecordValue()) {
		return ErrDomainUnverified
	}
	return nil
}

func unclaimedApplication(app model.ClientApplication) bool {
	return app.ClientID == "" && !app.ClientDeleted && (app.Status == "pending" || app.Status == "approved")
}

func sameApplicationTXT(a, b model.ClientApplication) bool {
	return a.ID == b.ID && a.ApplicantID == b.ApplicantID && a.DNSRecordName() == b.DNSRecordName() && a.DNSRecordValue() == b.DNSRecordValue()
}

// ApplicationAction 绑定申请人会话及其要操作的应用。
type ApplicationAction struct {
	Password          string
	SessionCredential string
	BrowserCredential string
	ApplicationID     string
	Action            string
	RedirectPaths     []string
}

// ManageCredentials 只允许申请人管理获批应用，明文密钥只随当次结果交付。
func (s *ApplicationService) ManageCredentials(ctx context.Context, in ApplicationAction) (ClientCreated, error) {
	// 按账号跨应用计数，轮换独立计数，所有敏感操作共享身份复核额度。DNS 复核不重复计数。
	sess, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, s.rt.nowUnix(), false)
	if err != nil {
		return ClientCreated{}, err
	}
	bucket, limit := "application-manage", 20
	if in.Action == "rotate" {
		bucket, limit = "application-rotate", 6
	}
	if err := s.rt.checkRateLimit(ctx, bucket, strconv.FormatInt(user.ID, 10), limit, 60); err != nil {
		return ClientCreated{}, err
	}
	// 昂贵的密码比较在写锁外完成，事务内重新验证会话版本与通行密钥时效。
	if in.Action != "delete_draft" {
		if err := s.rt.checkRateLimit(ctx, "developer-confirm", user.Subject, 6, 60); err != nil {
			return ClientCreated{}, err
		}
		if in.Password != "" || !recentPasskey(sess, s.rt.nowUnix()) {
			auth, err := s.rt.root.UserAuthByID(ctx, user.ID)
			if err != nil {
				return ClientCreated{}, err
			}
			if err := s.rt.comparePassword(ctx, auth.PasswordHash, in.Password); err != nil {
				return ClientCreated{}, err
			}
		}
	}
	var proof model.ClientApplication
	result, err := s.manageCredentials(ctx, in, &proof, nil)
	if !errors.Is(err, ErrDomainUnverified) || proof.ID == "" {
		return result, err
	}
	if err := s.verifyApplicationTXT(ctx, proof); err != nil {
		return ClientCreated{}, err
	}
	checkedAt := s.rt.nowUnix()
	return s.manageCredentials(ctx, in, &proof, &checkedAt)
}

func (s *ApplicationService) manageCredentials(ctx context.Context, in ApplicationAction, proof *model.ClientApplication, checkedAt *int64) (ClientCreated, error) {
	var result ClientCreated
	err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		active, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, now, false)
		if err != nil {
			return err
		}
		if err := s.requireDeveloper(ctx, tx, user); err != nil {
			return err
		}
		if in.Action != "delete_draft" && in.Password == "" && !recentPasskey(active, now) {
			return ErrInvalidCredentials
		}
		app, err := tx.ClientApplicationByID(ctx, in.ApplicationID)
		if errors.Is(err, dao.ErrNotFound) || (err == nil && app.ApplicantID != user.ID) {
			return ErrApplicationNotFound
		}
		if err != nil {
			return err
		}
		if in.Action == "delete_draft" {
			if !unclaimedApplication(app) {
				return ErrApplicationState
			}
			if err := tx.DeleteUnclaimedClientApplication(ctx, app.ID, user.ID); err != nil {
				return err
			}
			s.rt.opts.Logger.Info("审计: 开发者删除未领取凭据的申请", "user_id", user.ID, "application_id", app.ID, "domain", app.Domain)
			return nil
		}
		if app.Status != "approved" || app.ClientDeleted || (app.ClientID == "") != (in.Action == "claim") {
			return ErrApplicationState
		}
		if in.Action == "claim" {
			// DNS 核验通过后须在 30 分钟内领取凭据，防止域名过期转手后凭陈旧核验记录签发客户端。
			const dnsVerifyClaimTTL = 30 * 60
			if app.DNSVerifiedAt == nil || now-*app.DNSVerifiedAt > dnsVerifyClaimTTL {
				if checkedAt == nil {
					*proof = app
					return ErrDomainUnverified
				}
				if !sameApplicationTXT(app, *proof) || now-*checkedAt > dnsVerifyClaimTTL {
					return ErrDomainUnverified
				}
				if err := tx.ApproveVerifiedApplication(ctx, app.ID, user.ID, *checkedAt); err != nil {
					return err
				}
			}
			result, err = s.claim(ctx, tx, app, now)
			if err == nil {
				s.rt.opts.Logger.Info("审计: 开发者启用应用并领取凭据", "user_id", user.ID, "application_id", app.ID, "client_id", result.Client.ClientID, "domain", app.Domain)
			}
			return err
		}
		c, err := tx.ClientByID(ctx, app.ClientID)
		if err != nil {
			return err
		}
		action := in.Action
		if action == "disable" {
			action = "pause"
		}
		if action == "update_paths" {
			if c.DisabledAt != nil {
				return ErrClientDisabled
			}
			if err := s.updateRedirectPaths(ctx, tx, &c, in.RedirectPaths, now); err != nil {
				return err
			}
			s.rt.opts.Logger.Info("审计: 开发者更新应用回调路径", "user_id", user.ID, "application_id", app.ID, "client_id", c.ID)
			return nil
		}
		if action != "rotate" {
			if err := s.rt.transitionClient(ctx, tx, &c, action, false, now); err != nil {
				return err
			}
			s.rt.opts.Logger.Info("审计: 开发者变更应用状态", "user_id", user.ID, "application_id", app.ID, "client_id", c.ID, "action", action)
			return nil
		}
		if c.DisabledAt != nil {
			return ErrClientDisabled
		}
		secret, err := s.rt.randBase64URL(32)
		if err != nil {
			return err
		}
		if err := setClientSecretInTx(ctx, tx, &c, secret, now); err != nil {
			return err
		}
		result = ClientCreated{Client: clientToView(c), ClientSecret: secret}
		s.rt.opts.Logger.Info("审计: 开发者轮换应用密钥", "user_id", user.ID, "application_id", app.ID, "client_id", c.ID)
		return nil
	})
	if err != nil {
		return ClientCreated{}, err
	}
	return result, nil
}

func (s *ApplicationService) updateRedirectPaths(ctx context.Context, tx *dao.Store, c *model.Client, paths []string, now int64) error {
	if c.VerifiedDomain == "" || len(paths) != len(c.RedirectURIs) {
		return ErrInvalidInput
	}
	uris := make([]string, 0, len(paths))
	for i, rawPath := range paths {
		path, err := url.ParseRequestURI(rawPath)
		if err != nil || !strings.HasPrefix(rawPath, "/") || strings.HasPrefix(path.Path, "//") ||
			strings.ContainsAny(rawPath, "?#") || strings.Contains(path.Path, "\\") {
			return ErrInvalidInput
		}
		u, err := url.Parse(c.RedirectURIs[i])
		if err != nil {
			return err
		}
		u.Path, u.RawPath = path.Path, path.RawPath
		uris = append(uris, u.String())
	}
	if model.ValidateRedirectURIs(uris, s.rt.opts.RPRedirectHosts) != nil || !redirectsMatchDomain(uris, c.VerifiedDomain) {
		return ErrInvalidInput
	}
	if slices.Equal(uris, c.RedirectURIs) {
		return nil
	}
	c.RedirectURIs, c.UpdatedAt = uris, now
	if n, err := tx.UpdateClient(ctx, *c); err != nil {
		return err
	} else if n != 1 {
		return errors.New("更新回调路径失败")
	}
	return invalidateClientPendingInTx(ctx, tx, c.ID, now)
}

func (s *ApplicationService) claim(ctx context.Context, tx *dao.Store, app model.ClientApplication, now int64) (ClientCreated, error) {
	if err := s.validateApplicationURIs(app); err != nil {
		return ClientCreated{}, err
	}
	occupied, err := tx.ActiveDomainOccupied(ctx, app.Domain)
	if err != nil {
		return ClientCreated{}, err
	}
	if occupied {
		return ClientCreated{}, ErrApplicationState
	}
	id, err := s.rt.randBase64URL(16)
	if err != nil {
		return ClientCreated{}, err
	}
	secret, err := s.rt.randBase64URL(32)
	if err != nil {
		return ClientCreated{}, err
	}
	c := model.Client{
		ID: id, Name: app.Name, SecretHash: model.HashCredential(secret), RedirectURIs: app.RedirectURIs,
		Purpose: app.Purpose, Contact: app.Contact, PrivacyPolicyURL: app.PrivacyPolicyURL,
		SeparateHandler: app.SeparateHandler, AuthorizedScope: app.Scope, VerifiedDomain: app.Domain, NoticeVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := tx.InsertClient(ctx, c); err != nil {
		return ClientCreated{}, err
	}
	if err := tx.LinkApplicationClient(ctx, app.ID, id); err != nil {
		return ClientCreated{}, err
	}
	return ClientCreated{Client: clientToView(c), ClientSecret: secret}, nil
}

func (rt *sharedRuntime) pauseOwnedClientsInTx(ctx context.Context, tx *dao.Store, ownerID, now int64) error {
	apps, err := tx.ListClientApplications(ctx, &ownerID)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if app.ClientID == "" || app.ClientDeleted {
			continue
		}
		client, err := tx.ClientByID(ctx, app.ClientID)
		if err != nil {
			return err
		}
		if err := rt.transitionClient(ctx, tx, &client, "pause", true, now); err != nil {
			return err
		}
	}
	return nil
}

func (rt *sharedRuntime) deleteOwnedClientsInTx(ctx context.Context, tx *dao.Store, ownerID, now int64) error {
	apps, err := tx.ListClientApplications(ctx, &ownerID)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if app.ClientID == "" || app.ClientDeleted {
			continue
		}
		client, err := tx.ClientByID(ctx, app.ClientID)
		if err != nil {
			return err
		}
		if err := rt.transitionClient(ctx, tx, &client, "delete", true, now); err != nil {
			return err
		}
	}
	return nil
}
