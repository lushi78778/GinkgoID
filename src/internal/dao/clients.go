package dao

// 读写客户端注册信息、回调地址、密钥摘要与生命周期状态。
// 将数据库列组装成领域对象。调度撤销与权限判断的是服务层。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ActiveClientSecretHash 仅供锁外预检。写事务仍须读取当前配置并复核密钥与启停状态。
func (s *Store) ActiveClientSecretHash(ctx context.Context, id string) ([32]byte, error) {
	var digest []byte
	err := s.read().QueryRowContext(ctx, `SELECT secret_hash FROM clients WHERE id=? AND disabled_at IS NULL AND deleted_at IS NULL`, id).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return [32]byte{}, ErrNotFound
	}
	if err != nil {
		return [32]byte{}, fmt.Errorf("读取客户端密钥摘要: %w", err)
	}
	if len(digest) != 32 {
		return [32]byte{}, errors.New("客户端密钥摘要长度异常")
	}
	return [32]byte(digest), nil
}

// ClientByID 读取单个 RP 的配置、secret 摘要及附加邮箱域策略，未找到返回 ErrNotFound。
func (s *Store) ClientByID(ctx context.Context, id string) (model.Client, error) {
	const q = `SELECT c.id, c.name, c.secret_hash, c.redirect_uris_json, c.purpose, c.contact,
		c.privacy_policy_url, c.separate_handler, c.notice_version, c.created_at, c.updated_at, c.disabled_at,
		COALESCE(p.domains_json, '[]'), c.authorized_scope, c.verified_domain, c.paused_by_admin
		FROM clients c LEFT JOIN client_email_policies p ON p.client_id = c.id
		WHERE c.id = :id AND c.deleted_at IS NULL`
	var c model.Client
	var secretBytes []byte
	var urisJSON, domainsJSON string
	var sep, pausedByAdmin int
	var disabled sql.NullInt64
	err := s.read().QueryRowContext(ctx, q, sql.Named("id", id)).Scan(
		&c.ID, &c.Name, &secretBytes, &urisJSON, &c.Purpose, &c.Contact,
		&c.PrivacyPolicyURL, &sep, &c.NoticeVersion, &c.CreatedAt, &c.UpdatedAt, &disabled, &domainsJSON, &c.AuthorizedScope, &c.VerifiedDomain, &pausedByAdmin,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Client{}, ErrNotFound
	}
	if err != nil {
		return model.Client{}, fmt.Errorf("查询 RP: %w", err)
	}
	copy(c.SecretHash[:], secretBytes)
	c.SeparateHandler = sep == 1
	c.PausedByAdmin = pausedByAdmin == 1
	c.DisabledAt = scanOptionalInt64(disabled)
	if err := json.Unmarshal([]byte(urisJSON), &c.RedirectURIs); err != nil {
		return model.Client{}, fmt.Errorf("解码 RP 回调清单: %w", err)
	}
	if err := json.Unmarshal([]byte(domainsJSON), &c.AllowedEmailDomains); err != nil {
		return model.Client{}, fmt.Errorf("解码 RP 邮箱域策略: %w", err)
	}
	return c, nil
}

// ListClients 按创建时间和 ID 排序列出全部 RP 的公开配置（不读取 secret 摘要）。
func (s *Store) ListClients(ctx context.Context) ([]model.Client, error) {
	const q = `SELECT c.id, c.name, c.redirect_uris_json, c.purpose, c.contact,
		c.privacy_policy_url, c.separate_handler, c.notice_version, c.created_at, c.updated_at, c.disabled_at,
		COALESCE(p.domains_json, '[]'), c.authorized_scope, c.verified_domain, c.paused_by_admin
		FROM clients c LEFT JOIN client_email_policies p ON p.client_id = c.id
		WHERE c.deleted_at IS NULL
		ORDER BY c.created_at DESC, c.id`
	rows, err := s.read().QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("列出 RP: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []model.Client
	for rows.Next() {
		var c model.Client
		var urisJSON, domainsJSON string
		var sep, pausedByAdmin int
		var disabled sql.NullInt64
		if err := rows.Scan(
			&c.ID, &c.Name, &urisJSON, &c.Purpose, &c.Contact,
			&c.PrivacyPolicyURL, &sep, &c.NoticeVersion, &c.CreatedAt, &c.UpdatedAt, &disabled, &domainsJSON, &c.AuthorizedScope, &c.VerifiedDomain, &pausedByAdmin,
		); err != nil {
			return nil, fmt.Errorf("扫描 RP 列表: %w", err)
		}
		c.SeparateHandler = sep == 1
		c.PausedByAdmin = pausedByAdmin == 1
		c.DisabledAt = scanOptionalInt64(disabled)
		if err := json.Unmarshal([]byte(urisJSON), &c.RedirectURIs); err != nil {
			return nil, fmt.Errorf("解码 RP 回调清单: %w", err)
		}
		if err := json.Unmarshal([]byte(domainsJSON), &c.AllowedEmailDomains); err != nil {
			return nil, fmt.Errorf("解码 RP 邮箱域策略: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 RP 列表: %w", err)
	}
	return out, nil
}

// InsertClient 保存经 Service 校验的 RP 配置、secret 摘要及可选邮箱域策略。
func (s *Store) InsertClient(ctx context.Context, client model.Client) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	urisBytes, err := json.Marshal(client.RedirectURIs)
	if err != nil {
		return fmt.Errorf("编码 RP 回调清单: %w", err)
	}
	const q = `INSERT INTO clients(
		id, name, secret_hash, redirect_uris_json, purpose, contact, privacy_policy_url,
		separate_handler, authorized_scope, verified_domain, created_at, updated_at
	) VALUES (
		:id, :name, :secret_hash, :redirect_uris_json, :purpose, :contact, :privacy_policy_url,
		:separate_handler, :authorized_scope, :verified_domain, :now, :now
	)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("id", client.ID),
		sql.Named("name", client.Name),
		sql.Named("secret_hash", client.SecretHash[:]),
		sql.Named("redirect_uris_json", string(urisBytes)),
		sql.Named("purpose", client.Purpose),
		sql.Named("contact", client.Contact),
		sql.Named("privacy_policy_url", client.PrivacyPolicyURL),
		sql.Named("separate_handler", boolToInt(client.SeparateHandler)),
		sql.Named("authorized_scope", client.AuthorizedScope),
		sql.Named("verified_domain", client.VerifiedDomain),
		sql.Named("now", client.CreatedAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("插入 RP: %w", err)
	}
	if _, err := expectSingleRow(res); err != nil {
		return err
	}
	if len(client.AllowedEmailDomains) > 0 {
		return s.UpsertClientEmailPolicy(ctx, client.ID, client.AllowedEmailDomains)
	}
	return nil
}

// UpdateClient 写入同一写事务中读取并修改的 RP 配置，返回受影响行数。
func (s *Store) UpdateClient(ctx context.Context, client model.Client) (int64, error) {
	urisBytes, err := json.Marshal(client.RedirectURIs)
	if err != nil {
		return 0, fmt.Errorf("编码 RP 回调清单: %w", err)
	}
	const q = `UPDATE clients
		SET name = :name, secret_hash = :secret_hash, redirect_uris_json = :redirect_uris_json,
		    purpose = :purpose, contact = :contact, privacy_policy_url = :privacy_policy_url,
		    separate_handler = :separate_handler, notice_version = :notice_version,
		    updated_at = :now, disabled_at = :disabled_at, deleted_at = :deleted_at,
		    paused_by_admin = :paused_by_admin
		WHERE id = :id AND deleted_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("name", client.Name),
		sql.Named("secret_hash", client.SecretHash[:]),
		sql.Named("redirect_uris_json", string(urisBytes)),
		sql.Named("purpose", client.Purpose),
		sql.Named("contact", client.Contact),
		sql.Named("privacy_policy_url", client.PrivacyPolicyURL),
		sql.Named("separate_handler", boolToInt(client.SeparateHandler)),
		sql.Named("notice_version", client.NoticeVersion),
		sql.Named("now", client.UpdatedAt),
		sql.Named("disabled_at", nullableInt64(client.DisabledAt)),
		sql.Named("deleted_at", nullableInt64(client.DeletedAt)),
		sql.Named("paused_by_admin", boolToInt(client.PausedByAdmin)),
		sql.Named("id", client.ID),
	)
	if err != nil {
		return 0, fmt.Errorf("更新 RP: %w", err)
	}
	return singleRowConditional(res)
}

// UpsertClientEmailPolicy 保存单个 RP 的附加邮箱域允许清单，空切片写入 [] 表示沿用全局策略。
func (s *Store) UpsertClientEmailPolicy(ctx context.Context, clientID string, domains []string) error {
	if domains == nil {
		domains = []string{}
	}
	raw, err := json.Marshal(domains)
	if err != nil {
		return fmt.Errorf("编码 RP 邮箱域策略: %w", err)
	}
	const q = `INSERT INTO client_email_policies(client_id, domains_json) VALUES (:client_id, :domains_json)
		ON CONFLICT(client_id) DO UPDATE SET domains_json = excluded.domains_json`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("client_id", clientID), sql.Named("domains_json", string(raw)))
	if err != nil {
		return fmt.Errorf("写入 RP 邮箱域策略: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// InsertFlow 保存已验证的短期授权请求快照及浏览器绑定。
func (s *Store) InsertFlow(ctx context.Context, flow model.AuthorizationRequest) error {
	const q = `INSERT INTO authorization_requests(
		tx_hash, browser_hash, browser_id, client_id, redirect_uri, scope, state, nonce,
		code_challenge, notice_version, policy_version, prompt, max_age, expires_at
	) VALUES (
		:tx_hash, :browser_hash, :browser_id, :client_id, :uri, :scope, :state, :nonce,
		:challenge, :notice_version, :policy_version, :prompt, :max_age, :expires_at
	)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("tx_hash", flow.TxHash[:]),
		sql.Named("browser_hash", flow.BrowserHash[:]),
		sql.Named("browser_id", nullableInt64(flow.BrowserID)),
		sql.Named("client_id", flow.ClientID),
		sql.Named("uri", flow.RedirectURI),
		sql.Named("scope", flow.Scope),
		sql.Named("state", flow.State),
		sql.Named("nonce", flow.Nonce),
		sql.Named("challenge", flow.CodeChallenge),
		sql.Named("notice_version", flow.NoticeVersion),
		sql.Named("policy_version", flow.PolicyVersion),
		sql.Named("prompt", flow.Prompt),
		sql.Named("max_age", nullableInt64(flow.MaxAge)),
		sql.Named("expires_at", flow.ExpiresAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("插入授权流程: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// FlowByHash 读取绑定指定 flow Cookie 与句柄的授权请求快照，不匹配返回 ErrNotFound。
func (s *Store) FlowByHash(ctx context.Context, txHash, browserHash [32]byte) (model.AuthorizationRequest, error) {
	const q = `SELECT id, browser_id, client_id, redirect_uri, scope, state, nonce, code_challenge,
		notice_version, policy_version, prompt, max_age, reauth_session_id, expires_at, finished_at
		FROM authorization_requests WHERE tx_hash = :tx_hash AND browser_hash = :browser_hash`
	var f model.AuthorizationRequest
	var browserID, maxAge, reauthID, finished sql.NullInt64
	err := s.read().QueryRowContext(ctx, q,
		sql.Named("tx_hash", txHash[:]),
		sql.Named("browser_hash", browserHash[:]),
	).Scan(
		&f.ID, &browserID, &f.ClientID, &f.RedirectURI, &f.Scope, &f.State, &f.Nonce, &f.CodeChallenge,
		&f.NoticeVersion, &f.PolicyVersion, &f.Prompt, &maxAge, &reauthID, &f.ExpiresAt, &finished,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.AuthorizationRequest{}, ErrNotFound
	}
	if err != nil {
		return model.AuthorizationRequest{}, fmt.Errorf("查询授权流程: %w", err)
	}
	f.TxHash = txHash
	f.BrowserHash = browserHash
	f.BrowserID = scanOptionalInt64(browserID)
	f.MaxAge = scanOptionalInt64(maxAge)
	f.ReauthSessionID = scanOptionalInt64(reauthID)
	f.FinishedAt = scanOptionalInt64(finished)
	return f, nil
}

// BindFlowBrowser 在尚未关联浏览器且流程仍有效时写入 browser_id，返回受影响行数。
func (s *Store) BindFlowBrowser(ctx context.Context, id, browserID, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET browser_id = :browser_id
		WHERE id = :id AND browser_id IS NULL AND finished_at IS NULL AND expires_at > :now`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("browser_id", browserID), sql.Named("id", id), sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("绑定流程浏览器: %w", err)
	}
	return singleRowConditional(res)
}

// BindFlowSession 在流程有效时记录本次新建的 session ID，返回受影响行数。
func (s *Store) BindFlowSession(ctx context.Context, id, sessionID, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET reauth_session_id = :session_id
		WHERE id = :id AND finished_at IS NULL AND expires_at > :now`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("session_id", sessionID), sql.Named("id", id), sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("绑定流程重认证会话: %w", err)
	}
	return singleRowConditional(res)
}

// FinishFlow 原子标记授权流程已完成，防止重复签码，返回受影响行数。
func (s *Store) FinishFlow(ctx context.Context, id, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET finished_at = :now
		WHERE id = :id AND finished_at IS NULL AND expires_at > :now`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("id", id))
	if err != nil {
		return 0, fmt.Errorf("结束授权流程: %w", err)
	}
	return singleRowConditional(res)
}

// AbortClientFlows 关闭指定 RP 尚未结束的待办授权流程，返回受影响行数。
func (s *Store) AbortClientFlows(ctx context.Context, clientID string, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET finished_at = :now WHERE client_id = :client_id AND finished_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("client_id", clientID))
	if err != nil {
		return 0, fmt.Errorf("中止 RP 待办流程: %w", err)
	}
	return res.RowsAffected()
}

// AbortOfflineFlows 关闭包含 offline_access 范围的待办授权流程，返回受影响行数。
func (s *Store) AbortOfflineFlows(ctx context.Context, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET finished_at = :now
		WHERE (' ' || scope || ' ') LIKE '% offline_access %' AND finished_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("中止离线待办流程: %w", err)
	}
	return res.RowsAffected()
}

// AbortBrowserFlows 关闭指定浏览器尚未结束的待办授权流程，用于显式登出。
func (s *Store) AbortBrowserFlows(ctx context.Context, browserID, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET finished_at = :now WHERE browser_id = :browser_id AND finished_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("browser_id", browserID))
	if err != nil {
		return 0, fmt.Errorf("中止浏览器待办流程: %w", err)
	}
	return res.RowsAffected()
}

// AbortUserFlows 关闭已关联到指定用户会话的待办授权流程。
func (s *Store) AbortUserFlows(ctx context.Context, userID, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET finished_at = :now
		WHERE finished_at IS NULL AND reauth_session_id IN (SELECT id FROM sessions WHERE user_id = :user_id)`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("user_id", userID))
	if err != nil {
		return 0, fmt.Errorf("中止用户关联待办流程: %w", err)
	}
	return res.RowsAffected()
}

// AbortAllFlows 关闭全部尚未结束的待办授权流程，用于 OP 隐私规则版本升级。
func (s *Store) AbortAllFlows(ctx context.Context, now int64) (int64, error) {
	const q = `UPDATE authorization_requests SET finished_at = :now WHERE finished_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("中止全部待办流程: %w", err)
	}
	return res.RowsAffected()
}

// ConsentByPair 按用户与 RP 查询在线授权范围及修订号，未找到返回 ErrNotFound。
func (s *Store) ConsentByPair(ctx context.Context, userID int64, clientID string) (model.Consent, error) {
	const q = `SELECT scope, notice_version, policy_version, revision, granted_at
		FROM consents WHERE user_id = :user_id AND client_id = :client_id`
	c := model.Consent{UserID: userID, ClientID: clientID}
	var granted sql.NullInt64
	err := s.read().QueryRowContext(ctx, q, sql.Named("user_id", userID), sql.Named("client_id", clientID)).Scan(
		&c.Scope, &c.NoticeVersion, &c.PolicyVersion, &c.Revision, &granted,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Consent{}, ErrNotFound
	}
	if err != nil {
		return model.Consent{}, fmt.Errorf("查询在线同意: %w", err)
	}
	c.GrantedAt = scanOptionalInt64(granted)
	return c, nil
}

// ListActiveUserConsents 列出指定用户当前有效的 RP 在线或离线授权摘要，供账户页展示与撤回。
func (s *Store) ListActiveUserConsents(ctx context.Context, userID, now int64) ([]model.UserConsentSummary, error) {
	return s.ActiveConsentSummaries(ctx, userID, now, -1)
}

// ActiveConsentSummaries 允许导出按上限多取一条，普通列表传 -1。
func (s *Store) ActiveConsentSummaries(ctx context.Context, userID, now int64, limit int) ([]model.UserConsentSummary, error) {
	const q = `SELECT p.id, p.name, COALESCE(c.scope, '') AS online_scope, c.granted_at,
		EXISTS (
		    SELECT 1 FROM authorization_codes ac
		    JOIN refresh_tokens rt ON rt.code_id = ac.id
		    WHERE ac.user_id = :user_id AND ac.client_id = p.id
		      AND rt.rotated_at IS NULL AND rt.revoked_at IS NULL
		      AND rt.expires_at > :now AND rt.grant_expires_at > :now
		) AS has_active_offline
		FROM clients p
		LEFT JOIN consents c ON c.client_id = p.id AND c.user_id = :user_id
		WHERE p.deleted_at IS NULL AND p.disabled_at IS NULL
		  AND ((c.scope IS NOT NULL AND c.scope <> '') OR EXISTS (
		      SELECT 1 FROM authorization_codes ac
		      JOIN refresh_tokens rt ON rt.code_id = ac.id
		      WHERE ac.user_id = :user_id AND ac.client_id = p.id
		        AND rt.rotated_at IS NULL AND rt.revoked_at IS NULL
		        AND rt.expires_at > :now AND rt.grant_expires_at > :now
		  ))
		ORDER BY p.name, p.id LIMIT :limit`
	rows, err := s.read().QueryContext(ctx, q, sql.Named("user_id", userID), sql.Named("now", now), sql.Named("limit", limit))
	if err != nil {
		return nil, fmt.Errorf("列出用户已授权 RP: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []model.UserConsentSummary
	for rows.Next() {
		var item model.UserConsentSummary
		var granted sql.NullInt64
		var offline int
		if err := rows.Scan(&item.ClientID, &item.ClientName, &item.OnlineScope, &granted, &offline); err != nil {
			return nil, fmt.Errorf("扫描用户授权摘要: %w", err)
		}
		item.GrantedAt = scanOptionalInt64(granted)
		item.HasActiveOffline = offline == 1
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历用户授权摘要: %w", err)
	}
	return out, nil
}

// UpsertConsent 复核同一写事务读到的旧修订号并写入新修订，返回受影响行数。
func (s *Store) UpsertConsent(ctx context.Context, consent model.Consent, expectedRevision int64) (int64, error) {
	const q = `INSERT INTO consents(user_id, client_id, scope, notice_version, policy_version, revision, granted_at)
		VALUES (:user_id, :client_id, :scope, :notice_version, :policy_version, :expected_revision + 1, :granted_at)
		ON CONFLICT(user_id, client_id) DO UPDATE
		SET scope = excluded.scope, notice_version = excluded.notice_version,
		    policy_version = excluded.policy_version, revision = excluded.revision, granted_at = excluded.granted_at
		WHERE consents.revision = :expected_revision`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("user_id", consent.UserID),
		sql.Named("client_id", consent.ClientID),
		sql.Named("scope", consent.Scope),
		sql.Named("notice_version", consent.NoticeVersion),
		sql.Named("policy_version", consent.PolicyVersion),
		sql.Named("expected_revision", expectedRevision),
		sql.Named("granted_at", nullableInt64(consent.GrantedAt)),
	)
	if err != nil {
		return 0, fmt.Errorf("写入在线同意: %w", err)
	}
	return singleRowConditional(res)
}

// ClearClientConsents 清空指定 RP 的在线同意并递增修订号，返回受影响行数。
func (s *Store) ClearClientConsents(ctx context.Context, clientID string) (int64, error) {
	const q = `UPDATE consents SET scope = '', granted_at = NULL, revision = revision + 1
		WHERE client_id = :client_id AND scope <> ''`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("client_id", clientID))
	if err != nil {
		return 0, fmt.Errorf("清空 RP 在线同意: %w", err)
	}
	return res.RowsAffected()
}

// ClearAllConsents 清空全部 RP 的在线同意并递增修订号，用于 OP 隐私规则版本升级。
func (s *Store) ClearAllConsents(ctx context.Context) (int64, error) {
	const q = `UPDATE consents SET scope = '', granted_at = NULL, revision = revision + 1 WHERE scope <> ''`
	res, err := s.exec.ExecContext(ctx, q)
	if err != nil {
		return 0, fmt.Errorf("清空全部在线同意: %w", err)
	}
	return res.RowsAffected()
}

// ClearUserConsents 清空指定用户的全部在线同意并递增修订号，用于邮箱换绑处置。
func (s *Store) ClearUserConsents(ctx context.Context, userID int64) (int64, error) {
	const q = `UPDATE consents SET scope = '', granted_at = NULL, revision = revision + 1
		WHERE user_id = :user_id AND scope <> ''`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("user_id", userID))
	if err != nil {
		return 0, fmt.Errorf("清空用户在线同意: %w", err)
	}
	return res.RowsAffected()
}

// InsertConsentEvent 写入不可变的最少同意或撤回证据记录，重复 request_id 返回 ErrConflict。
func (s *Store) InsertConsentEvent(ctx context.Context, event model.ConsentEvent) error {
	const q = `INSERT INTO consent_events(
		id, key_version, subject_mac, event_type, client_id, notice_version,
		policy_version, notice_snapshot_json, request_id, retain_on_account_delete,
		occurred_at, retain_until
	) VALUES (
		:id, :key_version, :subject_mac, :event_type, :client_id, :notice_version,
		:policy_version, :notice_snapshot_json, :request_id, :retain_on_account_delete,
		:occurred_at, :retain_until
	)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("id", event.ID[:]),
		sql.Named("key_version", event.KeyVersion),
		sql.Named("subject_mac", event.SubjectMAC[:]),
		sql.Named("event_type", event.EventType),
		sql.Named("client_id", nullableString(event.ClientID)),
		sql.Named("notice_version", nullableInt64(event.NoticeVersion)),
		sql.Named("policy_version", event.PolicyVersion),
		sql.Named("notice_snapshot_json", event.NoticeSnapshotJSON),
		sql.Named("request_id", nullableString(event.RequestID)),
		sql.Named("retain_on_account_delete", boolToInt(event.RetainOnAccountDelete)),
		sql.Named("occurred_at", event.OccurredAt),
		sql.Named("retain_until", event.RetainUntil),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("写入同意证据: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// ConsentEventExistsByRequestID 查询指定人工办理编号是否已完成证据登记，保证 CLI 命令幂等重试。
func (s *Store) ConsentEventExistsByRequestID(ctx context.Context, requestID string) (bool, error) {
	var exists int
	if err := s.read().QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM consent_events WHERE request_id = :request_id)`,
		sql.Named("request_id", requestID),
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("查询办理编号证据: %w", err)
	}
	return exists == 1, nil
}

// HasValidOfflineConsentEvent 核验授权码关联的离线同意事件归属与有效期。
func (s *Store) HasValidOfflineConsentEvent(ctx context.Context, id [16]byte, clientID, keyVersion string, subjectMAC [32]byte, now int64) (bool, error) {
	const q = `SELECT EXISTS(
		SELECT 1 FROM consent_events
		WHERE id = :id AND event_type = 'rp_offline' AND client_id = :client_id
		  AND key_version = :key_version AND subject_mac = :subject_mac AND retain_until > :now
	)`
	var exists int
	if err := s.read().QueryRowContext(ctx, q,
		sql.Named("id", id[:]),
		sql.Named("client_id", clientID),
		sql.Named("key_version", keyVersion),
		sql.Named("subject_mac", subjectMAC[:]),
		sql.Named("now", now),
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("核验离线同意事件: %w", err)
	}
	return exists == 1, nil
}

// DeleteUserConsentEvents 删除注销账户的非留存或已到期同意证据。
func (s *Store) DeleteUserConsentEvents(ctx context.Context, keyVersion string, subjectMAC [32]byte, now int64) (int64, error) {
	const q = `DELETE FROM consent_events
		WHERE key_version = :key_version AND subject_mac = :subject_mac
		  AND (retain_on_account_delete = 0 OR retain_until <= :now)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("key_version", keyVersion),
		sql.Named("subject_mac", subjectMAC[:]),
		sql.Named("now", now),
	)
	if err != nil {
		return 0, fmt.Errorf("清理注销用户同意证据: %w", err)
	}
	return res.RowsAffected()
}
