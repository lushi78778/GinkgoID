package service

// 测试动态验证码、通行密钥和恢复码的设置及使用。
// 测试用可控制的挑战、模拟凭据或时间驱动服务，再检查认证结果与状态变更。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
)

// Verify independent TOTP login, same-window replay rejection, and recovery revocation.
func TestPasswordlessTOTPAndRecovery(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	accounts := env.svcs.Account

	// RFC 6238 SHA-1 test secret, using the six-digit suffix at time 59.
	settings := LoginMethodInput{Session: session, Browser: browser, Password: "owner-password-123", RateKey: "test-settings"}
	if step, ok := matchingTOTPStep([]byte("12345678901234567890"), "287082", 59, -1); !ok || step != 1 {
		t.Fatal("RFC TOTP value did not match")
	}

	// 管理员允许设置二次验证，但不能单独用动态验证码登录。
	settings.Action = "totp-begin"
	if _, err := accounts.ChangeLoginMethod(ctx, settings); err != nil {
		t.Fatal(err)
	}
	other, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	// 管理员禁止使用无密码单因素 TOTP 直接登录。
	env.clock.Advance(30 * time.Second)
	adminTOTP := LoginInput{Method: "totp", Username: "owner", Code: "000000", BrowserCredential: other.NewCredential, RateLimitKey: "test-login"}
	if _, err := accounts.Login(ctx, adminTOTP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("admin passwordless TOTP login must be rejected: %v", err)
	}

	// 普通已验证邮箱用户可使用 TOTP 登录，并覆盖重放、并发、10 次连续失败锁定与密码登录解锁。
	if _, err := accounts.CreateUser(ctx, CreateUserInput{Username: "alice", Password: "alice-password-123"}); err != nil {
		t.Fatal(err)
	}
	aliceBrowser, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	setupSess, err := accounts.Login(ctx, LoginInput{
		Username: "alice", Password: "alice-password-123",
		BrowserCredential: aliceBrowser.NewCredential, RateLimitKey: "alice-setup",
	})
	if err != nil {
		t.Fatal(err)
	}
	bindCh, err := env.svcs.Email.SendBindEmail(ctx, SendEmailInput{
		Email: "alice@example.org", FlowOrFormKey: setupSess.NewCredential,
		SessionCredential: setupSess.NewCredential, BrowserCredential: aliceBrowser.NewCredential,
		CurrentPassword: "alice-password-123", RateLimitKey: "alice-bind",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.svcs.Email.ConfirmBindEmail(ctx, ConfirmBindEmailInput{RateLimitKey: "192.0.2.1",
		SessionCredential: setupSess.NewCredential, BrowserCredential: aliceBrowser.NewCredential,
		FlowOrFormKey: setupSess.NewCredential, Challenge: bindCh.Challenge, Code: env.lastCode(t),
	}); err != nil {
		t.Fatal(err)
	}
	aliceSess, err := accounts.Login(ctx, LoginInput{
		Username: "alice", Password: "alice-password-123",
		BrowserCredential: aliceBrowser.NewCredential, RateLimitKey: "alice-login",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceSettings := LoginMethodInput{Session: aliceSess.NewCredential, Browser: aliceBrowser.NewCredential, Password: "alice-password-123", RateKey: "alice-settings", Action: "totp-begin"}
	aliceStart, err := accounts.ChangeLoginMethod(ctx, aliceSettings)
	if err != nil {
		t.Fatal(err)
	}
	aliceSecret, err := totpEncoding.DecodeString(aliceStart.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	aliceSettings.Action, aliceSettings.Challenge, aliceSettings.Password = "totp-finish", aliceStart.Challenge, ""
	aliceSettings.Code = "invalid"
	retry, err := accounts.ChangeLoginMethod(ctx, aliceSettings)
	if !errors.Is(err, ErrInvalidTOTPCode) || retry.Challenge != aliceStart.Challenge || retry.TOTPSecret != aliceStart.TOTPSecret {
		t.Fatalf("invalid TOTP did not retain the same enrollment challenge: %v", err)
	}
	aliceSettings.Code = totpCode(aliceSecret, env.clock.Now().Unix()/30)
	if _, err := accounts.ChangeLoginMethod(ctx, aliceSettings); err != nil {
		t.Fatal(err)
	}

	in := LoginInput{Method: "totp", Username: "alice", Code: aliceSettings.Code, BrowserCredential: other.NewCredential, RateLimitKey: "alice-totp-1"}
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("enrollment OTP could be reused: %v", err)
	}
	env.clock.Advance(30 * time.Second)
	in.Code = totpCode(aliceSecret, env.clock.Now().Unix()/30)
	signedIn, err := accounts.Login(ctx, in)
	if err != nil || signedIn.NewCredential == "" || signedIn.IsAdmin {
		t.Fatalf("TOTP login failed: %v", err)
	}
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("OTP could be replayed: %v", err)
	}
	env.clock.Advance(30 * time.Second)
	in.Code = totpCode(aliceSecret, env.clock.Now().Unix()/30)
	attempts := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := accounts.Login(ctx, in)
			attempts <- err
		}()
	}
	successes := 0
	for range 2 {
		switch err := <-attempts; {
		case err == nil:
			successes++
		case errors.Is(err, ErrInvalidCredentials):
		default:
			t.Fatalf("unexpected concurrent TOTP result: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent TOTP logins succeeded %d times", successes)
	}

	// 已认证开发者不能凭单个正确动态码建立会话。
	env.execTestSQL(t, "INSERT INTO developer_profiles(user_id,kind,name,contact_name,homepage,purpose,status,submitted_at,reviewed_at) SELECT id,'individual','a','a','https://example.org','test','approved',1,1 FROM users WHERE username='alice'")
	env.clock.Advance(16 * time.Minute)
	in.Code = totpCode(aliceSecret, env.clock.Now().Unix()/30)
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("开发者动态码直登", err)
	}
	env.execTestSQL(t, "DELETE FROM developer_profiles")
	// 连续 10 次错误动态码进入一小时冷却，密码登录提前解锁。
	for i := range totpHourThreshold {
		env.clock.Advance(16 * time.Minute)
		bad := LoginInput{Method: "totp", Username: "alice", Code: "000000", BrowserCredential: other.NewCredential, RateLimitKey: "alice-lock"}
		if bad.Code == totpCode(aliceSecret, env.clock.Now().Unix()/30) {
			bad.Code = "999999"
		}
		if _, err := accounts.Login(ctx, bad); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong TOTP #%d should fail: %v", i+1, err)
		}
	}
	env.clock.Advance(16 * time.Minute)
	lockedValid := LoginInput{Method: "totp", Username: "alice", Code: totpCode(aliceSecret, env.clock.Now().Unix()/30), BrowserCredential: other.NewCredential, RateLimitKey: "alice-lock"}
	if _, err := accounts.Login(ctx, lockedValid); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("locked TOTP should reject even valid code: %v", err)
	}
	if _, err := accounts.Login(ctx, LoginInput{Method: "password", Username: "alice", Password: "alice-password-123", BrowserCredential: other.NewCredential, RateLimitKey: "alice-unlock"}); err != nil {
		t.Fatalf("password login to unlock TOTP failed: %v", err)
	}
	env.clock.Advance(30 * time.Second)
	lockedValid.Code = totpCode(aliceSecret, env.clock.Now().Unix()/30)
	if _, err := accounts.Login(ctx, lockedValid); err != nil {
		t.Fatalf("TOTP login should work after password unlock: %v", err)
	}

	aliceSettings.Action, aliceSettings.Password = "recovery-generate", "alice-password-123"
	codes, err := accounts.ChangeLoginMethod(ctx, aliceSettings)
	if err != nil || len(codes.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("could not generate recovery codes: %v", err)
	}
	err = accounts.RecoverPassword(ctx, "alice", codes.RecoveryCodes[0], "recovered-password-123", "test-recovery")
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.RecoverPassword(ctx, "alice", codes.RecoveryCodes[1], "incorrect-recovery-123", "test-recovery"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old recovery code still works: %v", err)
	}
	if _, err := accounts.LoginMethods(ctx, signedIn.NewCredential, other.NewCredential); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("existing session survived recovery: %v", err)
	}
	in.Method, in.Password = "password", "recovered-password-123"
	reset, err := accounts.Login(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	view, err := accounts.LoginMethods(ctx, reset.NewCredential, other.NewCredential)
	if err != nil || view.TOTP || view.RecoveryCount != 0 {
		t.Fatalf("recovery did not clear methods: %+v, %v", view, err)
	}
}

// Exercise registration and discoverable login with a software authenticator key.
func TestPasskeyRegistrationAndLogin(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	accounts := env.svcs.Account
	settings := LoginMethodInput{Session: session, Browser: browser, Password: "owner-password-123", RateKey: "test-settings", Action: "passkey-register-begin"}
	start, err := accounts.ChangeLoginMethod(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	create := start.PublicOptions.(*protocol.CredentialCreation).Response
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := cbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	credentialID := []byte("test-passkey-credential-id")
	attested := passkeyTestAuthData(0x45, 0)
	attested = append(attested, make([]byte, 16)...)
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(credentialID)))
	attested = append(attested, credentialID...)
	attested = append(attested, pub...)
	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": attested})
	if err != nil {
		t.Fatal(err)
	}
	settings.Action, settings.Challenge, settings.Password = "passkey-register-finish", start.Challenge, ""
	settings.Response = passkeyTestResponse(t, credentialID, map[string][]byte{
		"clientDataJSON":    passkeyTestClientData(t, "webauthn.create", create.Challenge),
		"attestationObject": attestation,
	})
	if _, err := accounts.ChangeLoginMethod(ctx, settings); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.ChangeLoginMethod(ctx, settings); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("registration challenge replay: %v", err)
	}

	other, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	in := LoginInput{Method: "passkey", Username: "owner", BrowserCredential: other.NewCredential, RateLimitKey: "test-login"}
	assertion, err := accounts.BeginPasskeyLogin(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	get := assertion.PublicOptions.(*protocol.CredentialAssertion).Response
	client := passkeyTestClientData(t, "webauthn.get", get.Challenge)
	authData := passkeyTestAuthData(0x05, 1)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	handle, err := json.Marshal(create.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	var userHandle string
	if err := json.Unmarshal(handle, &userHandle); err != nil {
		t.Fatal(err)
	}
	handleBytes, err := base64.RawURLEncoding.DecodeString(userHandle)
	if err != nil {
		t.Fatal(err)
	}
	in.Challenge = assertion.Challenge
	in.Response = passkeyTestResponse(t, credentialID, map[string][]byte{
		"clientDataJSON": client, "authenticatorData": authData, "signature": signature, "userHandle": handleBytes,
	})
	wrongBrowser := in
	wrongBrowser.BrowserCredential = browser
	if _, err := accounts.Login(ctx, wrongBrowser); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("cross-browser challenge worked: %v", err)
	}
	result, err := accounts.Login(ctx, in)
	if err != nil || result.NewCredential == "" {
		t.Fatalf("passkey login failed: %v", err)
	}
	actor := AdminActor{SessionCredential: result.NewCredential, BrowserCredential: other.NewCredential}
	if _, err := accounts.rt.confirmAdmin(ctx, actor, ""); err != nil {
		t.Fatalf("新通行密钥会话未通过确认: %v", err)
	}
	if _, err := accounts.rt.confirmAdmin(ctx, AdminActor{SessionCredential: session, BrowserCredential: browser}, ""); err == nil {
		t.Fatal("其他会话复用了验证")
	}
	env.clock.Advance(299 * time.Second)
	if _, err := accounts.rt.confirmAdmin(ctx, actor, ""); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(time.Second)
	if _, err := accounts.rt.confirmAdmin(ctx, actor, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("五分钟后仍能确认", err)
	}
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login challenge could be replayed: %v", err)
	}

	// 验证失败断言仍销毁一次性挑战（不可用同一挑战重试合法签名）。
	failAssertion, err := accounts.BeginPasskeyLogin(ctx, LoginInput{Method: "passkey", Username: "owner", BrowserCredential: other.NewCredential, RateLimitKey: "test-login-fail"})
	if err != nil {
		t.Fatal(err)
	}
	failGet := failAssertion.PublicOptions.(*protocol.CredentialAssertion).Response
	failClient := passkeyTestClientData(t, "webauthn.get", failGet.Challenge)
	failAuthData := passkeyTestAuthData(0x05, 2)
	failClientHash := sha256.Sum256(failClient)
	failDigest := sha256.Sum256(append(append([]byte{}, failAuthData...), failClientHash[:]...))
	failSig, err := ecdsa.SignASN1(rand.Reader, key, failDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	badAttempt := LoginInput{
		Method: "passkey", Username: "owner", BrowserCredential: other.NewCredential, RateLimitKey: "test-login-fail",
		Challenge: failAssertion.Challenge,
		Response:  passkeyTestResponse(t, credentialID, map[string][]byte{"clientDataJSON": failClient, "authenticatorData": failAuthData, "signature": []byte("bad-sig"), "userHandle": handleBytes}),
	}
	if _, err := accounts.Login(ctx, badAttempt); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("invalid passkey signature should fail: %v", err)
	}
	retryGood := badAttempt
	retryGood.Response = passkeyTestResponse(t, credentialID, map[string][]byte{"clientDataJSON": failClient, "authenticatorData": failAuthData, "signature": failSig, "userHandle": handleBytes})
	if _, err := accounts.Login(ctx, retryGood); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("consumed WebAuthn challenge should not be reusable after failed attempt: %v", err)
	}

	// 平台确认与通行密钥断言必须同时有效，普通登录不能消费二次验证的挑战。
	x := bindAdminExternal(t, accounts, LoginInput{CurrentSession: session, BrowserCredential: browser, RateLimitKey: "binding"})
	isolated, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	ext := LoginInput{BrowserCredential: isolated.NewCredential, ExpectedGen: isolated.Generation, RateLimitKey: "external-passkey"}
	confirm, err := mockExternalStep(ctx, accounts, ext, externalFlow{Provider: x.Provider, Identity: x})
	if err != nil || !confirm.Admin {
		t.Fatal("缺少管理员确认", err)
	}
	options, err := accounts.BeginExternalPasskey(ctx, ext, x.Provider, confirm.Handle)
	if err != nil {
		t.Fatal(err)
	}
	data := passkeyTestClientData(t, "webauthn.get", options.PublicOptions.(*protocol.CredentialAssertion).Response.Challenge)
	ch := sha256.Sum256(data)
	hash := sha256.Sum256(append(append([]byte{}, failAuthData...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	proof := passkeyTestResponse(t, credentialID, map[string][]byte{"clientDataJSON": data, "authenticatorData": failAuthData, "signature": sig, "userHandle": handleBytes})
	plain := ext
	plain.Username, plain.Method, plain.Challenge, plain.Response = "owner", "passkey", options.Challenge, proof
	if _, err := accounts.Login(ctx, plain); err == nil {
		t.Fatal("跨用途使用通行密钥挑战")
	}
	verified, err := accounts.FinishExternal(ctx, ext, ExternalConfirmation{Provider: x.Provider, Handle: confirm.Handle, Method: "passkey", Challenge: options.Challenge, Response: proof})
	if err != nil || !verified.IsAdmin || verified.NewCredential == "" {
		t.Fatal("平台加通行密钥验证失败", err)
	}

	// 验证 SignCount 回退触发 CloneWarning 后持久化冻结该通行密钥。
	cloneAssertion, err := accounts.BeginPasskeyLogin(ctx, LoginInput{Method: "passkey", Username: "owner", BrowserCredential: other.NewCredential, RateLimitKey: "test-login-clone"})
	if err != nil {
		t.Fatal(err)
	}
	cloneGet := cloneAssertion.PublicOptions.(*protocol.CredentialAssertion).Response
	cloneClient := passkeyTestClientData(t, "webauthn.get", cloneGet.Challenge)
	cloneAuthData := passkeyTestAuthData(0x05, 1) // 低于已记录的 SignCount=1，触发 CloneWarning
	cloneClientHash := sha256.Sum256(cloneClient)
	cloneDigest := sha256.Sum256(append(append([]byte{}, cloneAuthData...), cloneClientHash[:]...))
	cloneSig, err := ecdsa.SignASN1(rand.Reader, key, cloneDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.Login(ctx, LoginInput{
		Method: "passkey", Username: "owner", BrowserCredential: other.NewCredential, RateLimitKey: "test-login-clone",
		Challenge: cloneAssertion.Challenge,
		Response:  passkeyTestResponse(t, credentialID, map[string][]byte{"clientDataJSON": cloneClient, "authenticatorData": cloneAuthData, "signature": cloneSig, "userHandle": handleBytes}),
	}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("cloned passkey must be rejected: %v", err)
	}
	methodsAfterClone, err := accounts.LoginMethods(ctx, session, browser)
	if err != nil {
		t.Fatal(err)
	}
	if len(methodsAfterClone.Passkeys) != 1 || !methodsAfterClone.Passkeys[0].Frozen {
		t.Fatalf("cloned passkey should be listed as frozen in settings: %+v", methodsAfterClone.Passkeys)
	}
	owner, err := accounts.rt.root.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if keys, err := accounts.rt.root.LoginPasskeys(ctx, owner.ID); err != nil || len(keys) != 0 {
		t.Fatalf("frozen passkey should be excluded from login: %v, %v", keys, err)
	}

	settings.Action, settings.KeyID, settings.Password = "passkey-remove", base64.RawURLEncoding.EncodeToString(credentialID), "owner-password-123"
	removed, err := accounts.ChangeLoginMethod(ctx, settings)
	if err != nil || !removed.SignedOut {
		t.Fatalf("passkey removal failed: %v", err)
	}
	if _, err := accounts.LoginMethods(ctx, result.NewCredential, other.NewCredential); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session signed in with removed passkey remained active: %v", err)
	}
}

func passkeyTestAuthData(flags byte, count uint32) []byte {
	rp := sha256.Sum256([]byte("id.example.org"))
	return binary.BigEndian.AppendUint32(append(rp[:], flags), count)
}

func passkeyTestClientData(t *testing.T, ceremony string, challenge []byte) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"type": ceremony, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": "https://id.example.org",
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func passkeyTestResponse(t *testing.T, id []byte, response map[string][]byte) string {
	t.Helper()
	values := make(map[string]string, len(response))
	for name, value := range response {
		values[name] = base64.RawURLEncoding.EncodeToString(value)
	}
	rawID := base64.RawURLEncoding.EncodeToString(id)
	payload, err := json.Marshal(map[string]any{
		"type": "public-key", "id": rawID, "rawId": rawID, "response": values, "clientExtensionResults": map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func TestTOTPCooldown(t *testing.T) {
	for n, w := range map[int]int64{4: 0, 5: 1000, 9: 1000, 10: 3700, 14: 3700, 15: 21700, 16: 21700} {
		if got := totpCooldown(100, n); got != w {
			t.Fatal(n, got, w)
		}
	}
}
