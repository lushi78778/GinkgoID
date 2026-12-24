package upstream

import (
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const (
	huaweiOAuth  = "https://oauth-login.cloud.huawei.com/oauth2/v3"
	huaweiIssuer = "https://accounts.huawei.com"
)

func huaweiIdentity(raw, clientID, nonce string, fetchKeys func(any) error) (model.ExternalIdentity, error) {
	var identity model.ExternalIdentity
	if raw == "" || nonce == "" {
		return identity, ErrUnavailable
	}
	var claims struct {
		jwt.RegisteredClaims
		Nonce string `json:"nonce"`
		AZP   string `json:"azp"`
	}
	_, err := jwt.ParseWithClaims(raw, &claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		if kid == "" {
			return nil, ErrUnavailable
		}
		var jwks struct {
			Keys []struct {
				Kid, Kty, Use, N, E string
			}
		}
		if err := fetchKeys(&jwks); err != nil {
			return nil, err
		}
		for _, key := range jwks.Keys {
			if key.Kid == kid && key.Kty == "RSA" && key.Use == "sig" {
				return huaweiRSAKey(key.N, key.E)
			}
		}
		return nil, ErrUnavailable
	}, jwt.WithValidMethods([]string{"RS256", "PS256"}), jwt.WithIssuer(huaweiIssuer),
		jwt.WithAudience(clientID), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(30*time.Second))
	if err != nil || claims.IssuedAt == nil || claims.Nonce != nonce ||
		(len(claims.Audience) > 1 && claims.AZP != clientID) || (claims.AZP != "" && claims.AZP != clientID) ||
		len(claims.Subject) > 255 || strings.TrimSpace(claims.Subject) == "" {
		return identity, ErrUnavailable
	}
	identity.ID = claims.Subject
	return identity, nil
}

func huaweiRSAKey(modulus, exponent string) (*rsa.PublicKey, error) {
	n, nErr := base64.RawURLEncoding.DecodeString(modulus)
	e, eErr := base64.RawURLEncoding.DecodeString(exponent)
	if nErr != nil || eErr != nil || len(n) < 256 || len(n) > 1024 || len(e) == 0 || len(e) > 4 {
		return nil, ErrUnavailable
	}
	exp := new(big.Int).SetBytes(e).Int64()
	if exp < 3 || exp > 1<<31-1 || exp%2 == 0 {
		return nil, ErrUnavailable
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp)}, nil
}
