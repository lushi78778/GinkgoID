package service

// 处理授权码兑换、刷新令牌轮换、UserInfo 和令牌撤销。
// 客户端、用户和授权状态需要一起校验。消费旧凭据与写入新凭据放在同一事务，成功提交后才交给调用方。

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

// TokenService 实现 OAuth/OIDC 授权码兑换、刷新令牌轮换与重用检测以及 UserInfo，见技术文档 §6.3、§6.4、§11.2。
type TokenService struct {
	rt *sharedRuntime
}

// ExchangeCode 校验客户端、授权码和 PKCE S256，在单写事务内消费码、写入凭据摘要并签发 RS256 ID Token，见 RFC 6749 §4.1.3 与 RFC 7636 §4.6。
// 关键步骤：复核客户端与绑定快照、处理已用码重放撤销、条件消费授权码、落库访问与刷新令牌、签发 ID Token 并在提交后返回明文。
func (s *TokenService) ExchangeCode(ctx context.Context, in CodeInput) (TokenResult, error) {
	if in.ClientID == "" || in.ClientSecret == "" {
		return TokenResult{}, ErrInvalidClient
	}
	if in.Code == "" || in.RedirectURI == "" || in.CodeVerifier == "" {
		return TokenResult{}, ErrInvalidInput
	}
	if s.rt.opts.SigningKey == nil {
		return TokenResult{}, errors.New("签名私钥未配置")
	}

	// 只读预检客户端密钥，避免伪造凭据流量进入 BEGIN IMMEDIATE 全局写锁。
	if preClient, preErr := s.rt.root.ClientByID(ctx, in.ClientID); errors.Is(preErr, store.ErrNotFound) || (preErr == nil && (preClient.DisabledAt != nil || !s.rt.matchClientSecret(preClient, in.ClientSecret))) {
		return TokenResult{}, ErrInvalidClient
	} else if preErr != nil {
		return TokenResult{}, preErr
	}

	rawAccess, err := s.rt.randBase64URL(32)
	if err != nil {
		return TokenResult{}, err
	}
	rawRefresh, err := s.rt.randBase64URL(32)
	if err != nil {
		return TokenResult{}, err
	}

	var result TokenResult
	var bizErr error
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		client, err := tx.ClientByID(ctx, in.ClientID)
		if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil || !s.rt.matchClientSecret(client, in.ClientSecret) {
			return ErrInvalidClient
		}
		if err != nil {
			return err
		}

		codeHash := model.HashCredential(in.Code)
		grant, err := tx.CodeByHash(ctx, codeHash)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidGrant
		}
		if err != nil {
			return err
		}
		if grant.ClientID != client.ID || grant.RedirectURI != in.RedirectURI || !oidc.VerifyS256(in.CodeVerifier, grant.CodeChallenge) {
			return ErrInvalidGrant
		}

		// RFC 6749 §4.1.2：经验证的已消费授权码重放时，在同一事务撤销该授权全部派生凭据并先提交，再返回 invalid_grant。
		if grant.UsedAt != nil {
			sel := model.TokenSelector{CodeID: &grant.ID}
			if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
				return err
			}
			if _, err := tx.RevokeRefreshTokens(ctx, sel, now); err != nil {
				return err
			}
			s.rt.opts.Logger.Warn("检测到已消费授权码重放，已撤销派生凭据", "user_id", grant.UserID, "client_id", client.ID)
			// 业务结果是拒绝兑换，但撤销动作必须保存。事务回调先成功，外层再返回协议错误。
			bizErr = ErrInvalidGrant
			return nil
		}

		if grant.InvalidatedAt != nil || grant.ExpiresAt <= now || grant.UserDisabledAt != nil ||
			!hasRedirectURI(client.RedirectURIs, in.RedirectURI) || !s.isRedirectHostAllowed(in.RedirectURI) {
			return ErrInvalidGrant
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, grant.UserID, client.AllowedEmailDomains); err != nil {
			return ErrInvalidGrant
		}

		// 条件更新只允许仍可用的码被消费一次。行数为 1 后才创建派生令牌。
		consumed, err := tx.ConsumeCode(ctx, codeHash, now)
		if err != nil {
			return err
		}
		if consumed != 1 {
			return ErrInvalidGrant
		}

		if err := tx.InsertAccessToken(ctx, model.AccessToken{
			TokenHash: model.HashCredential(rawAccess),
			CodeID:    grant.ID,
			Scope:     grant.Scope,
			IssuedAt:  now,
			ExpiresAt: now + model.AccessTokenTTL,
		}); err != nil {
			return err
		}

		issuedRefresh := ""
		if model.HasScope(grant.Scope, "offline_access") {
			if !s.rt.opts.EnableOfflineAccess {
				return ErrInvalidGrant
			}
			if !s.verifyOfflineConsentInTx(ctx, tx, grant, now) {
				return errors.New("离线授权码缺少有效离线同意证据")
			}
			if err := tx.InsertRefreshToken(ctx, model.RefreshToken{
				TokenHash:      model.HashCredential(rawRefresh),
				CodeID:         grant.ID,
				IssuedAt:       now,
				ExpiresAt:      now + model.RefreshTokenIdleTTL,
				GrantExpiresAt: now + model.RefreshTokenMaxTTL,
			}); err != nil {
				return err
			}
			issuedRefresh = rawRefresh
		}

		idToken, err := oidc.SignIDToken(s.rt.opts.SigningKey, oidc.IDClaims{
			Issuer:   s.rt.opts.Issuer,
			Subject:  grant.Subject,
			Audience: []string{client.ID},
			Expires:  now + model.IDTokenTTL,
			Issued:   now,
			AuthTime: grant.AuthTime,
			Nonce:    grant.Nonce,
		})
		if err != nil {
			return err
		}

		result = TokenResult{
			TokenType:    "Bearer",
			AccessToken:  rawAccess,
			ExpiresIn:    model.AccessTokenTTL,
			Scope:        grant.Scope,
			IDToken:      idToken,
			RefreshToken: issuedRefresh,
		}
		return nil
	})
	if err != nil {
		return TokenResult{}, err
	}
	if bizErr != nil {
		return TokenResult{}, bizErr
	}
	return result, nil
}

// RotateRefreshToken 在立即写事务内轮换刷新令牌并检测重用，见 RFC 6749 §6、OIDC Core §12.2 与 RFC 9700 §4.14.2。
// 关键步骤：校验客户端与归属、检测已轮换重用并先提交撤销、校验可选 scope 收窄、条件标记轮换并落库新凭据。
// 已轮换令牌的重用结果只在撤销事务成功提交后返回 ErrTokenReused。
func (s *TokenService) RotateRefreshToken(ctx context.Context, in RefreshInput) (TokenResult, error) {
	if !s.rt.opts.EnableOfflineAccess {
		return TokenResult{}, ErrUnsupportedGrantType
	}
	if in.ClientID == "" || in.ClientSecret == "" {
		return TokenResult{}, ErrInvalidClient
	}
	if in.RefreshToken == "" {
		return TokenResult{}, ErrInvalidInput
	}

	// 只读预检客户端密钥，避免伪造凭据流量争抢全局写锁。
	if preClient, preErr := s.rt.root.ClientByID(ctx, in.ClientID); errors.Is(preErr, store.ErrNotFound) || (preErr == nil && (preClient.DisabledAt != nil || !s.rt.matchClientSecret(preClient, in.ClientSecret))) {
		return TokenResult{}, ErrInvalidClient
	} else if preErr != nil {
		return TokenResult{}, preErr
	}

	rawAccess, err := s.rt.randBase64URL(32)
	if err != nil {
		return TokenResult{}, err
	}
	rawRefresh, err := s.rt.randBase64URL(32)
	if err != nil {
		return TokenResult{}, err
	}

	var result TokenResult
	var bizErr error
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		client, err := tx.ClientByID(ctx, in.ClientID)
		if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil || !s.rt.matchClientSecret(client, in.ClientSecret) {
			return ErrInvalidClient
		}
		if err != nil {
			return err
		}

		rtHash := model.HashCredential(in.RefreshToken)
		grant, err := tx.RefreshByHash(ctx, rtHash)
		if errors.Is(err, store.ErrNotFound) || grant.ClientID != client.ID {
			return ErrInvalidGrant
		}
		if err != nil {
			return err
		}
		if grant.RevokedAt != nil || grant.GrantExpiresAt <= now || grant.UserDisabledAt != nil {
			return ErrInvalidGrant
		}

		// RFC 9700 §4.14.2：已轮换且原授权仍有效的旧刷新令牌被重用时，撤销同次授权全部凭据并提交。
		if grant.RotatedAt != nil {
			sel := model.TokenSelector{CodeID: &grant.CodeID}
			if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
				return err
			}
			if _, err := tx.RevokeRefreshTokens(ctx, sel, now); err != nil {
				return err
			}
			s.rt.opts.Logger.Warn("检测到刷新令牌重用，已撤销同次授权凭据", "user_id", grant.UserID, "client_id", client.ID)
			bizErr = ErrTokenReused
			return nil
		}

		if grant.ExpiresAt <= now {
			return ErrInvalidGrant
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, grant.UserID, client.AllowedEmailDomains); err != nil {
			return ErrInvalidGrant
		}

		accessScope := grant.Scope
		if in.HasScope {
			parsed, err := model.ParseScopeList(in.Scope)
			if err != nil {
				return ErrInvalidScope
			}
			filtered := model.FilterKnownScopes(parsed, true)
			if filtered == "" || !model.IsScopeSubset(in.Scope, grant.Scope) {
				return ErrInvalidScope
			}
			accessScope = filtered
		}

		rotated, err := tx.ConsumeRefreshToken(ctx, rtHash, now)
		if err != nil {
			return err
		}
		if rotated != 1 {
			return ErrInvalidGrant
		}

		// 轮换只延长这一代令牌的使用窗口，仍受原授权的绝对截止时间约束。
		accessExp := min(now+model.AccessTokenTTL, grant.GrantExpiresAt)
		refreshExp := min(now+model.RefreshTokenIdleTTL, grant.GrantExpiresAt)
		if err := tx.InsertAccessToken(ctx, model.AccessToken{
			TokenHash: model.HashCredential(rawAccess),
			CodeID:    grant.CodeID,
			Scope:     accessScope,
			IssuedAt:  now,
			ExpiresAt: accessExp,
		}); err != nil {
			return err
		}
		if err := tx.InsertRefreshToken(ctx, model.RefreshToken{
			TokenHash:      model.HashCredential(rawRefresh),
			CodeID:         grant.CodeID,
			IssuedAt:       now,
			ExpiresAt:      refreshExp,
			GrantExpiresAt: grant.GrantExpiresAt,
		}); err != nil {
			return err
		}

		result = TokenResult{
			TokenType:    "Bearer",
			AccessToken:  rawAccess,
			ExpiresIn:    accessExp - now,
			Scope:        accessScope,
			RefreshToken: rawRefresh,
		}
		return nil
	})
	if err != nil {
		return TokenResult{}, err
	}
	if bizErr != nil {
		return TokenResult{}, bizErr
	}
	return result, nil
}

// UserInfo 校验 Bearer Access Token 并按授权范围返回公开声明，见 OIDC Core §5.3 与 RFC 6750 §3。
func (s *TokenService) UserInfo(ctx context.Context, credential string) (UserInfoResult, error) {
	if credential == "" {
		return UserInfoResult{}, ErrInvalidAccessToken
	}
	now := s.rt.nowUnix()
	id, err := s.rt.root.AccessIdentityByHash(ctx, model.HashCredential(credential))
	if errors.Is(err, store.ErrNotFound) {
		return UserInfoResult{}, ErrInvalidAccessToken
	}
	if err != nil {
		return UserInfoResult{}, err
	}
	if id.RevokedAt != nil || id.ExpiresAt <= now || id.ClientDisabledAt != nil || id.UserDisabledAt != nil {
		return UserInfoResult{}, ErrInvalidAccessToken
	}
	client, err := s.rt.root.ClientByID(ctx, id.ClientID)
	if err != nil || client.DisabledAt != nil {
		return UserInfoResult{}, ErrInvalidAccessToken
	}
	if err := s.rt.checkUserEmailForClient(ctx, s.rt.root, id.UserID, client.AllowedEmailDomains); err != nil {
		return UserInfoResult{}, ErrInvalidAccessToken
	}
	if !model.HasScope(id.Scope, "openid") {
		return UserInfoResult{}, ErrInsufficientScope
	}
	res := UserInfoResult{Sub: id.Subject}
	if model.HasScope(id.Scope, "profile") {
		res.PreferredUsername = id.Username
	}
	return res, nil
}

// RevokeToken 按 RFC 7009 校验客户端身份并撤销归属该客户端的 Access Token 或 Refresh Token。
// 未知、已过期或归属其他客户端的令牌均静默返回 nil（HTTP 200），不暴露令牌归属信息。
func (s *TokenService) RevokeToken(ctx context.Context, clientID, clientSecret, rawToken string) error {
	if clientID == "" || clientSecret == "" {
		return ErrInvalidClient
	}
	if preClient, preErr := s.rt.root.ClientByID(ctx, clientID); errors.Is(preErr, store.ErrNotFound) || (preErr == nil && (preClient.DisabledAt != nil || !s.rt.matchClientSecret(preClient, clientSecret))) {
		return ErrInvalidClient
	} else if preErr != nil {
		return preErr
	}
	if rawToken == "" {
		return ErrInvalidInput
	}
	hash := model.HashCredential(rawToken)
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		client, err := tx.ClientByID(ctx, clientID)
		if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil || !s.rt.matchClientSecret(client, clientSecret) {
			return ErrInvalidClient
		}
		if err != nil {
			return err
		}
		if rtGrant, err := tx.RefreshByHash(ctx, hash); err == nil && rtGrant.ClientID == client.ID {
			sel := model.TokenSelector{CodeID: &rtGrant.CodeID}
			if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
				return err
			}
			_, err := tx.RevokeRefreshTokens(ctx, sel, now)
			return err
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if accessID, err := tx.AccessIdentityByHash(ctx, hash); err == nil && accessID.ClientID == client.ID {
			_, err := tx.RevokeAccessTokenByHash(ctx, hash, now)
			return err
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	})
}

func (s *TokenService) verifyOfflineConsentInTx(ctx context.Context, tx *store.Store, grant model.CodeGrant, now int64) bool {
	if len(grant.OfflineConsentEventID) != 16 {
		return false
	}
	var eventID [16]byte
	copy(eventID[:], grant.OfflineConsentEventID)
	for ver, key := range s.rt.opts.PrivacyKeys.Keys {
		subMAC := model.DerivePrivacyMAC(key, purposeConsentSubject, grant.PrivacySubject)
		ok, err := tx.HasValidOfflineConsentEvent(ctx, eventID, grant.ClientID, ver, subMAC, now)
		if err == nil && ok {
			return true
		}
	}
	return false
}

func (s *TokenService) isRedirectHostAllowed(rawURI string) bool {
	if len(s.rt.opts.RPRedirectHosts) == 0 {
		return true
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	return slices.Contains(s.rt.opts.RPRedirectHosts, strings.ToLower(u.Hostname()))
}
