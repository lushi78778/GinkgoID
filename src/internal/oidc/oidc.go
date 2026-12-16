package oidc

// 实现 OIDC 所需的本地密码学运算，包括 RSA 签名、公钥公开与 PKCE S256。
// ID Token 使用私钥签名，RP 用 JWKS 公钥验签。PKCE 则把 verifier 算成 challenge 后比较。

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
)

// IDClaims 表示 Code Flow 下的 ID Token 载荷，时间使用 Unix 秒，见 OIDC Core §2。
type IDClaims struct {
	SID      string   `json:"sid,omitempty"`
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience []string `json:"aud"`
	Expires  int64    `json:"exp"`
	Issued   int64    `json:"iat"`
	AuthTime int64    `json:"auth_time"`
	Nonce    string   `json:"nonce,omitempty"`
}

// JWK 表示可在 JWKS 中公开的 RSA 签名公钥，见 RFC 7517 §4。
type JWK struct {
	KeyType   string `json:"kty"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

// JWKS 表示用于 /jwks.json 输出的公钥集合，见 RFC 7517 §5。
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// ParseRSAPrivateKey 从单个 PKCS#8 PEM 块解析并检查至少 2048 位的 RSA 私钥。
func ParseRSAPrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("需要单个未加密的 PKCS#8 PEM 私钥")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("签名密钥必须为至少 2048 位的 RSA")
	}
	if err := key.Validate(); err != nil {
		return nil, err
	}
	return key, nil
}

// ParseRSAPublicKey 从单个 SPKI PEM 块解析并检查至少 2048 位的 RSA 公钥。
func ParseRSAPublicKey(data []byte) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("需要单个 SPKI PEM 公钥")
	}
	value, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || key.E < 3 || key.E%2 == 0 {
		return nil, errors.New("额外公钥必须为至少 2048 位的有效 RSA")
	}
	return key, nil
}

// PublicJWK 编码 RSA 公钥，并按 RFC 7638 §3 计算 kid 指纹。
func PublicJWK(key *rsa.PublicKey) (JWK, error) {
	if key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.BitLen() < 2048 ||
		key.E < 3 || key.E%2 == 0 {
		return JWK{}, errors.New("RSA 公钥无效")
	}
	encode := base64.RawURLEncoding.EncodeToString
	// JWA §6.3.1 要求 n 与 e 使用无符号最短字节编码。
	n := encode(key.N.Bytes())
	e := encode(big.NewInt(int64(key.E)).Bytes())
	// RFC 7638 §3 只纳入必要成员，按 e、kty、n 排序且无空白。
	canonical := `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`
	digest := sha256.Sum256([]byte(canonical))
	return JWK{
		KeyType:   "RSA",
		Use:       "sig",
		Algorithm: "RS256",
		KeyID:     encode(digest[:]),
		Modulus:   n,
		Exponent:  e,
	}, nil
}

// BuildJWKS 从活动公钥及额外轮换公钥生成按 kid 去重并排序的 JWKS 集合，见 OIDC Core §10.1.1。
func BuildJWKS(primary *rsa.PublicKey, extras []*rsa.PublicKey) (JWKS, error) {
	if primary == nil {
		return JWKS{}, errors.New("主签名公钥缺失")
	}
	seen := make(map[string]JWK, 1+len(extras))
	primaryJWK, err := PublicJWK(primary)
	if err != nil {
		return JWKS{}, err
	}
	seen[primaryJWK.KeyID] = primaryJWK
	for _, pub := range extras {
		jwk, err := PublicJWK(pub)
		if err != nil {
			return JWKS{}, err
		}
		seen[jwk.KeyID] = jwk
	}
	keys := make([]JWK, 0, len(seen))
	for _, k := range seen {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b JWK) int {
		return strings.Compare(a.KeyID, b.KeyID)
	})
	return JWKS{Keys: keys}, nil
}

// SignIDToken 使用已验证的 RSA 私钥签发 RS256 Compact JWS 格式的 ID Token，见 RFC 7515 §5.1 与 RFC 7518 §3.3。
func SignIDToken(key *rsa.PrivateKey, claims IDClaims) (string, error) {
	if key == nil {
		return "", errors.New("签名私钥缺失")
	}
	jwk, err := PublicJWK(&key.PublicKey)
	if err != nil {
		return "", err
	}
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": jwk.KeyID, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode(header) + "." + encode(body)
	digest := sha256.Sum256([]byte(input))
	// RS256 的签名算法为 RSASSA-PKCS1-v1_5，见 RFC 7518 §3.3。
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + encode(signature), nil
}

// ValidateCodeChallenge 校验 43 字符无填充规范 32 字节 base64url 的 PKCE S256 challenge，见 RFC 7636 §4.2。
func ValidateCodeChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(decoded) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == challenge
}

// ComputeS256Challenge 按 RFC 7636 §4.2 计算 verifier 对应的 S256 challenge。
func ComputeS256Challenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// VerifyS256 校验 verifier 与已保存的 PKCE S256 challenge，见 RFC 7636 §4.1、§4.6。
func VerifyS256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || len(challenge) != 43 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		c := verifier[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			continue
		}
		return false
	}
	computed := ComputeS256Challenge(verifier)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}
