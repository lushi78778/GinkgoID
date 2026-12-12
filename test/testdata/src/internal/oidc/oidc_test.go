package oidc

// 验证 ID Token 签名、公钥公开和 PKCE 的可观察结果。
// 从输出反向验签或重新计算 challenge，确认能与协议另一方互操作。

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

// TestVerifyS256_RFCVector 验证 RFC 7636 附录 B 的 challenge 和错误 verifier。
func TestVerifyS256_RFCVector(t *testing.T) {
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	cases := []struct {
		name     string
		verifier string
		want     bool
	}{
		{"标准向量", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", true},
		{"单个合法字符变化", "aBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", false},
		{"空 verifier", "", false},
		{"不足43字符", strings.Repeat("a", 42), false},
		{"超过128字符", strings.Repeat("a", 129), false},
		{"包含非法字符空格", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := VerifyS256(tc.verifier, challenge); got != tc.want {
				t.Errorf("校验结果为 %t，期望 %t", got, tc.want)
			}
		})
	}
}

// TestValidateCodeChallenge_Rules 验证 PKCE S256 challenge 的规范 43 字符 base64url 规则，见 RFC 7636 §4.2。
func TestValidateCodeChallenge_Rules(t *testing.T) {
	cases := []struct {
		name      string
		challenge string
		want      bool
	}{
		{"合法标准向量", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", true},
		{"长度不足", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c", false},
		{"包含填充等号", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=", false},
		{"非规范末尾比特", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN", false},
		{"包含标准base64斜杠", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw/cM", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateCodeChallenge(tc.challenge); got != tc.want {
				t.Errorf("challenge=%q: got=%t, want=%t", tc.challenge, got, tc.want)
			}
		})
	}
}

// TestSignIDToken_VerifyAndTamper 验证 RS256 ID Token 签发、验签、claims 及篡改检测，见 OIDC Core §2 与 RFC 7515。
func TestSignIDToken_VerifyAndTamper(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成测试 RSA 密钥失败: %v", err)
	}
	wantClaims := IDClaims{
		Issuer:   "https://id.example.org",
		Subject:  "sub-123",
		Audience: []string{"rp1"},
		Expires:  1700000300,
		Issued:   1700000000,
		AuthTime: 1699999900,
		Nonce:    "nonce-xyz",
	}
	token, err := SignIDToken(key, wantClaims)
	if err != nil {
		t.Fatalf("签发 ID Token 失败: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWS 段数为 %d，期望 3", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("解码 header 失败: %v", err)
	}
	var hdr map[string]string
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		t.Fatalf("解析 header JSON 失败: %v", err)
	}
	jwk, err := PublicJWK(&key.PublicKey)
	if err != nil {
		t.Fatalf("导出 PublicJWK 失败: %v", err)
	}
	if hdr["alg"] != "RS256" || hdr["typ"] != "JWT" || hdr["kid"] != jwk.KeyID {
		t.Errorf("header 不符合预期: %+v", hdr)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("解码 payload 失败: %v", err)
	}
	var gotClaims IDClaims
	if err := json.Unmarshal(payloadBytes, &gotClaims); err != nil {
		t.Fatalf("解析 payload JSON 失败: %v", err)
	}
	if gotClaims.Issuer != wantClaims.Issuer || gotClaims.Subject != wantClaims.Subject || gotClaims.Nonce != wantClaims.Nonce {
		t.Errorf("claims 不匹配: got=%+v want=%+v", gotClaims, wantClaims)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("解码签名失败: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		t.Fatalf("使用公钥验签失败: %v", err)
	}

	// 篡改 payload 后验签必须失败。
	tampered := sha256.Sum256([]byte(parts[0] + "." + parts[1] + "x"))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, tampered[:], sigBytes); err == nil {
		t.Error("篡改载荷后验签意外成功")
	}
}

// TestParseRSAKeys_Validation 验证 PKCS#8 私钥、SPKI 公钥解析与弱密钥/非 RSA 密钥拒绝，见技术文档 §10。
func TestParseRSAKeys_Validation(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成 RSA 密钥失败: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("编码 PKCS#8 失败: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	if _, err := ParseRSAPrivateKey(privPEM); err != nil {
		t.Fatalf("解析合法 PKCS#8 私钥失败: %v", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("编码 SPKI 失败: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if _, err := ParseRSAPublicKey(pubPEM); err != nil {
		t.Fatalf("解析合法 SPKI 公钥失败: %v", err)
	}

	// 非 RSA 密钥（ECDSA）必须拒绝。
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 ECDSA 密钥失败: %v", err)
	}
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	if _, err := ParseRSAPrivateKey(ecPEM); err == nil {
		t.Error("ECDSA 私钥应被拒绝")
	}

	// 小于 2048 位的 RSA 密钥必须拒绝。
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("生成 1024 位 RSA 密钥失败: %v", err)
	}
	weakDER, _ := x509.MarshalPKCS8PrivateKey(weakKey)
	weakPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: weakDER})
	if _, err := ParseRSAPrivateKey(weakPEM); err == nil {
		t.Error("1024 位 RSA 私钥应被拒绝")
	}

	// BuildJWKS 去重与排序。
	rsaKey2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成第二把 RSA 密钥失败: %v", err)
	}
	jwks, err := BuildJWKS(&rsaKey.PublicKey, []*rsa.PublicKey{&rsaKey.PublicKey, &rsaKey2.PublicKey})
	if err != nil {
		t.Fatalf("BuildJWKS 失败: %v", err)
	}
	if len(jwks.Keys) != 2 {
		t.Fatalf("去重后密钥数量=%d，期望 2", len(jwks.Keys))
	}
	if jwks.Keys[0].KeyID >= jwks.Keys[1].KeyID {
		t.Error("JWKS 公钥未按 kid 升序排列")
	}
}
