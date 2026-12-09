package service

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

	settings.Action = "totp-begin"
	start, err := accounts.ChangeLoginMethod(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := totpEncoding.DecodeString(start.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	settings.Action, settings.Challenge = "totp-finish", start.Challenge
	settings.Password, settings.Code = "", "invalid"
	retry, err := accounts.ChangeLoginMethod(ctx, settings)
	if !errors.Is(err, ErrInvalidTOTPCode) || retry.Challenge != start.Challenge || retry.TOTPSecret != start.TOTPSecret {
		t.Fatalf("invalid TOTP did not retain the same enrollment challenge: %v", err)
	}
	settings.Code = totpCode(secret, env.clock.Now().Unix()/30)
	if _, err := accounts.ChangeLoginMethod(ctx, settings); err != nil {
		t.Fatal(err)
	}
	other, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	in := LoginInput{Method: "totp", Username: "owner", Code: settings.Code, BrowserCredential: other.NewCredential, RateLimitKey: "test-login"}
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("enrollment OTP could be reused: %v", err)
	}
	env.clock.Advance(30 * time.Second)
	in.Code = totpCode(secret, env.clock.Now().Unix()/30)
	signedIn, err := accounts.Login(ctx, in)
	if err != nil || signedIn.NewCredential == "" || !signedIn.IsAdmin {
		t.Fatalf("TOTP login failed: %v", err)
	}
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("OTP could be replayed: %v", err)
	}
	env.clock.Advance(30 * time.Second)
	in.Code = totpCode(secret, env.clock.Now().Unix()/30)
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
	settings.Action, settings.Password = "recovery-generate", "owner-password-123"
	codes, err := accounts.ChangeLoginMethod(ctx, settings)
	if err != nil || len(codes.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("could not generate recovery codes: %v", err)
	}
	err = accounts.RecoverPassword(ctx, "owner", codes.RecoveryCodes[0], "recovered-password-123", "test-recovery")
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.RecoverPassword(ctx, "owner", codes.RecoveryCodes[1], "incorrect-recovery-123", "test-recovery"); !errors.Is(err, ErrInvalidCredentials) {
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
	if _, err := accounts.Login(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login challenge could be replayed: %v", err)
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
