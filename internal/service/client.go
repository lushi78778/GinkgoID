package service

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/lushi78778/GinkgoID/internal/model"
	"github.com/lushi78778/GinkgoID/internal/store"
)

// ClientService 管理管理员对 RP 的查询、登记、修改、轮换 secret 与停用，见技术文档 §6.6、§9.4 与 §12.1。
type ClientService struct {
	rt *sharedRuntime
}

// ListClients 检查管理员会话并列出全部 RP 的公开配置。
func (s *ClientService) ListClients(ctx context.Context, actor AdminActor) ([]ClientView, error) {
	now := s.rt.nowUnix()
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, actor.SessionCredential, actor.BrowserCredential, now, false)
	if err != nil {
		return nil, err
	}
	if !user.IsAdmin {
		return nil, ErrForbidden
	}
	clients, err := s.rt.root.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ClientView, 0, len(clients))
	for _, c := range clients {
		out = append(out, clientToView(c))
	}
	return out, nil
}

// GetClient 检查管理员会话并读取指定 RP 的公开配置。
func (s *ClientService) GetClient(ctx context.Context, actor AdminActor, id string) (ClientView, error) {
	now := s.rt.nowUnix()
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, actor.SessionCredential, actor.BrowserCredential, now, false)
	if err != nil {
		return ClientView{}, err
	}
	if !user.IsAdmin {
		return ClientView{}, ErrForbidden
	}
	c, err := s.rt.root.ClientByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ClientView{}, ErrClientNotFound
	}
	if err != nil {
		return ClientView{}, err
	}
	return clientToView(c), nil
}

// CreateClient 校验管理员 5 分钟确认窗口、回调清单与告知字段后登记 RP，明文 secret 仅随当次返回值交付。
func (s *ClientService) CreateClient(ctx context.Context, actor AdminActor, in ClientInput) (ClientCreated, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return ClientCreated{}, ErrInvalidInput
	}
	if err := model.ValidateRedirectURIs(in.RedirectURIs, s.rt.opts.RPRedirectHosts); err != nil {
		return ClientCreated{}, ErrInvalidInput
	}
	if err := validateOptionalPrivacyURL(in.PrivacyPolicyURL); err != nil {
		return ClientCreated{}, ErrInvalidInput
	}
	domains, err := model.NormalizeDomainList(in.AllowedEmailDomains)
	if err != nil {
		return ClientCreated{}, ErrInvalidInput
	}

	clientID, err := s.rt.randBase64URL(16)
	if err != nil {
		return ClientCreated{}, err
	}
	clientSecret, err := s.rt.randBase64URL(32)
	if err != nil {
		return ClientCreated{}, err
	}

	var created model.Client
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, adminUser, err := s.rt.verifyAdminReauthInTx(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		created = model.Client{
			ID:                  clientID,
			Name:                name,
			SecretHash:          model.HashCredential(clientSecret),
			RedirectURIs:        append([]string(nil), in.RedirectURIs...),
			Purpose:             strings.TrimSpace(in.Purpose),
			Contact:             strings.TrimSpace(in.Contact),
			PrivacyPolicyURL:    strings.TrimSpace(in.PrivacyPolicyURL),
			SeparateHandler:     in.SeparateHandler,
			NoticeVersion:       1,
			AllowedEmailDomains: domains,
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		if err := tx.InsertClient(ctx, created); err != nil {
			return err
		}
		s.rt.opts.Logger.Info("审计: 管理员登记 RP", "admin_id", adminUser.ID, "client_id", clientID)
		return nil
	})
	if err != nil {
		return ClientCreated{}, err
	}
	return ClientCreated{Client: clientToView(created), ClientSecret: clientSecret}, nil
}

// UpdateClient 在事务内复核管理员密码确认窗口并更新 RP；告知或邮箱策略变化时递增版本并撤销旧同意与凭据，见技术文档 §9.4 与 §18.3。
func (s *ClientService) UpdateClient(ctx context.Context, actor AdminActor, id string, in ClientPatch) (ClientView, error) {
	hasOtherFields := in.Name != nil || in.RedirectURIs != nil || in.Purpose != nil ||
		in.Contact != nil || in.PrivacyPolicyURL != nil || in.SeparateHandler != nil ||
		in.RefreshNotice || in.AllowedEmailDomains != nil

	if in.Disabled != nil {
		if !*in.Disabled || hasOtherFields {
			return ClientView{}, ErrInvalidInput
		}
		return s.DisableClient(ctx, actor, id)
	}
	if !hasOtherFields {
		return ClientView{}, ErrInvalidInput
	}
	if in.RedirectURIs != nil {
		if err := model.ValidateRedirectURIs(*in.RedirectURIs, s.rt.opts.RPRedirectHosts); err != nil {
			return ClientView{}, ErrInvalidInput
		}
	}
	if in.PrivacyPolicyURL != nil {
		if err := validateOptionalPrivacyURL(*in.PrivacyPolicyURL); err != nil {
			return ClientView{}, ErrInvalidInput
		}
	}
	var normDomains []string
	if in.AllowedEmailDomains != nil {
		var err error
		normDomains, err = model.NormalizeDomainList(*in.AllowedEmailDomains)
		if err != nil {
			return ClientView{}, ErrInvalidInput
		}
	}

	var updated model.Client
	err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, adminUser, err := s.rt.verifyAdminReauthInTx(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		c, err := tx.ClientByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return ErrClientNotFound
		}
		if err != nil {
			return err
		}
		if c.DisabledAt != nil {
			return ErrClientDisabled
		}

		noticeChanged := in.RefreshNotice
		emailPolicyChanged := false

		if in.Name != nil {
			trimmed := strings.TrimSpace(*in.Name)
			if trimmed == "" || len(trimmed) > 128 {
				return ErrInvalidInput
			}
			if trimmed != c.Name {
				c.Name = trimmed
				noticeChanged = true
			}
		}
		if in.RedirectURIs != nil {
			if c.VerifiedDomain != "" && !redirectsMatchDomain(*in.RedirectURIs, c.VerifiedDomain) {
				return ErrInvalidInput
			}
			c.RedirectURIs = append([]string(nil), (*in.RedirectURIs)...)
		}
		if in.Purpose != nil {
			trimmed := strings.TrimSpace(*in.Purpose)
			if trimmed != c.Purpose {
				c.Purpose = trimmed
				noticeChanged = true
			}
		}
		if in.Contact != nil {
			trimmed := strings.TrimSpace(*in.Contact)
			if trimmed != c.Contact {
				c.Contact = trimmed
				noticeChanged = true
			}
		}
		if in.PrivacyPolicyURL != nil {
			trimmed := strings.TrimSpace(*in.PrivacyPolicyURL)
			if trimmed != c.PrivacyPolicyURL {
				c.PrivacyPolicyURL = trimmed
				noticeChanged = true
			}
		}
		if in.SeparateHandler != nil && *in.SeparateHandler != c.SeparateHandler {
			c.SeparateHandler = *in.SeparateHandler
			noticeChanged = true
		}
		if in.AllowedEmailDomains != nil && !slices.Equal(normDomains, c.AllowedEmailDomains) {
			c.AllowedEmailDomains = normDomains
			emailPolicyChanged = true
		}

		if noticeChanged {
			c.NoticeVersion++
		}
		c.UpdatedAt = now

		if n, err := tx.UpdateClient(ctx, c); err != nil || n != 1 {
			return errors.New("更新 RP 失败")
		}
		if emailPolicyChanged {
			if err := tx.UpsertClientEmailPolicy(ctx, c.ID, normDomains); err != nil {
				return err
			}
		}
		if noticeChanged || emailPolicyChanged {
			if err := revokeClientAuthorizationsInTx(ctx, tx, c.ID, now); err != nil {
				return err
			}
		}
		updated = c
		s.rt.opts.Logger.Info("审计: 管理员更新 RP", "admin_id", adminUser.ID, "client_id", c.ID, "notice_changed", noticeChanged)
		return nil
	})
	if err != nil {
		return ClientView{}, err
	}
	return clientToView(updated), nil
}

func redirectsMatchDomain(uris []string, domain string) bool {
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Hostname(), domain) {
			return false
		}
	}
	return true
}

// RotateClientSecret 事务更新 RP 的 secret 摘要并在提交后返回新明文，旧 secret 立即失效。
func (s *ClientService) RotateClientSecret(ctx context.Context, actor AdminActor, id string) (ClientCreated, error) {
	newSecret, err := s.rt.randBase64URL(32)
	if err != nil {
		return ClientCreated{}, err
	}
	var updated model.Client
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, adminUser, err := s.rt.verifyAdminReauthInTx(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		c, err := tx.ClientByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return ErrClientNotFound
		}
		if err != nil {
			return err
		}
		if c.DisabledAt != nil {
			return ErrClientDisabled
		}
		if err := setClientSecretInTx(ctx, tx, &c, newSecret, now); err != nil {
			return err
		}
		updated = c
		s.rt.opts.Logger.Info("审计: 管理员轮换 RP 密钥", "admin_id", adminUser.ID, "client_id", c.ID)
		return nil
	})
	if err != nil {
		return ClientCreated{}, err
	}
	return ClientCreated{Client: clientToView(updated), ClientSecret: newSecret}, nil
}

// DisableClient 在单个事务内停用 RP 并撤销其全部未消费码、待办流程、Access Token 与 Refresh Token。
func (s *ClientService) DisableClient(ctx context.Context, actor AdminActor, id string) (ClientView, error) {
	var updated model.Client
	err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		_, adminUser, err := s.rt.verifyAdminReauthInTx(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		c, err := tx.ClientByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return ErrClientNotFound
		}
		if err != nil {
			return err
		}
		if c.DisabledAt != nil {
			return ErrClientDisabled
		}
		if err := disableClientInTx(ctx, tx, &c, now); err != nil {
			return err
		}
		updated = c
		s.rt.opts.Logger.Info("审计: 管理员停用 RP", "admin_id", adminUser.ID, "client_id", c.ID)
		return nil
	})
	if err != nil {
		return ClientView{}, err
	}
	return clientToView(updated), nil
}

func setClientSecretInTx(ctx context.Context, tx *store.Store, c *model.Client, secret string, now int64) error {
	c.SecretHash = model.HashCredential(secret)
	c.UpdatedAt = now
	if n, err := tx.UpdateClient(ctx, *c); err != nil || n != 1 {
		return errors.New("轮换 RP secret 失败")
	}
	return nil
}

func disableClientInTx(ctx context.Context, tx *store.Store, c *model.Client, now int64) error {
	c.DisabledAt = &now
	c.UpdatedAt = now
	if n, err := tx.UpdateClient(ctx, *c); err != nil || n != 1 {
		return errors.New("停用 RP 失败")
	}
	return revokeClientAuthorizationsInTx(ctx, tx, c.ID, now)
}

func revokeClientAuthorizationsInTx(ctx context.Context, tx *store.Store, clientID string, now int64) error {
	if _, err := tx.ClearClientConsents(ctx, clientID); err != nil {
		return err
	}
	if _, err := tx.AbortClientFlows(ctx, clientID, now); err != nil {
		return err
	}
	if _, err := tx.InvalidateClientCodes(ctx, clientID, now); err != nil {
		return err
	}
	sel := model.TokenSelector{ClientID: &clientID}
	if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
		return err
	}
	if _, err := tx.RevokeRefreshTokens(ctx, sel, now); err != nil {
		return err
	}
	return nil
}

func validateOptionalPrivacyURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > 2048 {
		return ErrInvalidInput
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ErrInvalidInput
	}
	return nil
}
