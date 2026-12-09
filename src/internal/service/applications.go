package service

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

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
	return s.rt.root.ListClientApplications(ctx, &user.ID)
}

// ListForReview 返回管理员有权审核的接入申请，不包含任何客户端密钥。
func (s *ApplicationService) ListForReview(ctx context.Context, actor AdminActor) ([]model.ClientApplication, error) {
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, actor.SessionCredential, actor.BrowserCredential, s.rt.nowUnix(), false)
	if err != nil {
		return nil, err
	}
	if !user.IsAdmin {
		return nil, ErrForbidden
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
	id, err := s.rt.randBase64URL(16)
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, now, false)
		if err != nil {
			return err
		}
		if err := s.requireDeveloper(ctx, tx, user); err != nil {
			return err
		}
		app.ID = id
		app.ApplicantID = user.ID
		app.CreatedAt = now
		return tx.InsertClientApplication(ctx, app)
	})
}

func (s *ApplicationService) validateApplicationURIs(app model.ClientApplication) error {
	if err := model.ValidateRedirectURIs(app.RedirectURIs, s.rt.opts.RPRedirectHosts); err != nil {
		return ErrInvalidInput
	}
	if !redirectsMatchDomain(app.RedirectURIs, app.Domain) {
		return ErrInvalidInput
	}
	privacy, err := url.Parse(app.PrivacyPolicyURL)
	if err != nil || privacy.Scheme != "https" || privacy.User != nil ||
		validateOptionalPrivacyURL(app.PrivacyPolicyURL) != nil {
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
	if errors.Is(err, store.ErrNotFound) || (err == nil && app.ApplicantID != user.ID) {
		return ErrApplicationNotFound
	}
	if err != nil {
		return err
	}
	if app.Status == "approved" {
		return nil
	}
	if app.Status != "pending" {
		return ErrApplicationState
	}
	if err := s.rt.checkRateLimit(ctx, "application-dns", id, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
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
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, now, false)
		if err != nil {
			return err
		}
		if err := s.requireDeveloper(ctx, tx, user); err != nil {
			return err
		}
		current, err := tx.ClientApplicationByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && current.ApplicantID != user.ID) {
			return ErrApplicationNotFound
		}
		if err != nil {
			return err
		}
		if current.Status == "approved" {
			return nil
		}
		if current.Status != "pending" || current.Domain != app.Domain {
			return ErrApplicationState
		}
		if err := s.validateApplicationURIs(current); err != nil {
			return err
		}
		return tx.ApproveVerifiedApplication(ctx, id, user.ID, now)
	})
}

// ApplicationAction 绑定申请人会话及其要操作的应用。
type ApplicationAction struct {
	SessionCredential string
	BrowserCredential string
	ApplicationID     string
	Action            string
	RedirectPaths     []string
}

// ManageCredentials 只允许申请人管理获批应用，明文密钥只随当次结果交付。
func (s *ApplicationService) ManageCredentials(ctx context.Context, in ApplicationAction) (ClientCreated, error) {
	var result ClientCreated
	err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, now, false)
		if err != nil {
			return err
		}
		if err := s.requireDeveloper(ctx, tx, user); err != nil {
			return err
		}
		app, err := tx.ClientApplicationByID(ctx, in.ApplicationID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && app.ApplicantID != user.ID) {
			return ErrApplicationNotFound
		}
		if err != nil {
			return err
		}
		if app.Status != "approved" || app.ClientDeleted || (app.ClientID == "") != (in.Action == "claim") {
			return ErrApplicationState
		}
		if in.Action == "claim" {
			result, err = s.claim(ctx, tx, app, now)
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
			return s.updateRedirectPaths(ctx, tx, &c, in.RedirectPaths, now)
		}
		if action != "rotate" {
			return s.rt.transitionClient(ctx, tx, &c, action, false, now)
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
		return nil
	})
	if err != nil {
		return ClientCreated{}, err
	}
	return result, nil
}

func (s *ApplicationService) updateRedirectPaths(ctx context.Context, tx *store.Store, c *model.Client, paths []string, now int64) error {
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
	if n, err := tx.UpdateClient(ctx, *c); err != nil || n != 1 {
		return errors.New("更新回调路径失败")
	}
	return invalidateClientPendingInTx(ctx, tx, c.ID, now)
}

func (s *ApplicationService) claim(ctx context.Context, tx *store.Store, app model.ClientApplication, now int64) (ClientCreated, error) {
	if err := s.validateApplicationURIs(app); err != nil {
		return ClientCreated{}, err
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

func (rt *sharedRuntime) deleteOwnedClientsInTx(ctx context.Context, tx *store.Store, ownerID, now int64) error {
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
