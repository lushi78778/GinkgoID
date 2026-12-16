package oidc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// KeySet 使用一个签名私钥和多个仅验签公钥，按 kid 精确选择，禁止算法降级。
type KeySet struct {
	primary *rsa.PrivateKey
	verify  map[string]*rsa.PublicKey
	Public  JWKS
}

func NewKeySet(pem []byte, extras [][]byte) (*KeySet, error) {
	key, err := ParseRSAPrivateKey(pem)
	if err != nil {
		return nil, err
	}
	k := &KeySet{primary: key, verify: make(map[string]*rsa.PublicKey)}
	keys := []*rsa.PublicKey{&key.PublicKey}
	for _, data := range extras {
		pub, err := ParseRSAPublicKey(data)
		if err != nil {
			return nil, err
		}
		keys = append(keys, pub)
	}
	for _, pub := range keys {
		jwk, err := PublicJWK(pub)
		if err != nil {
			return nil, err
		}
		k.verify[jwk.KeyID] = pub
	}
	k.Public, err = BuildJWKS(keys[0], keys[1:])
	return k, err
}

func (k *KeySet) Sign(c IDClaims) (string, error) { return SignIDToken(k.primary, c) }

// VerifyHint 仅用于本站签发的短期退出提示，调用方还须核对登记回调和浏览器会话。
func (k *KeySet) VerifyHint(raw, issuer string, now int64) (IDClaims, error) {
	invalid := errors.New("退出提示无效")
	var c IDClaims
	if len(raw) > 8192 {
		return c, invalid
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return c, invalid
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	header, err := decode(parts[0])
	var meta struct{ Alg, Kid, Typ string }
	if err != nil || json.Unmarshal(header, &meta) != nil || meta.Alg != "RS256" || meta.Typ != "JWT" {
		return c, invalid
	}
	pub := k.verify[meta.Kid]
	sig, err := decode(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || pub == nil || rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
		return c, invalid
	}
	body, err := decode(parts[1])
	if err != nil || json.Unmarshal(body, &c) != nil || c.Issuer != issuer || c.Expires <= now || c.Issued > now || len(c.Audience) != 1 || c.Subject == "" || c.SID == "" {
		return IDClaims{}, invalid
	}
	return c, nil
}
