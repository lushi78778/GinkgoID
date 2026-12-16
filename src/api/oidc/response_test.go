package oidc

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestDiscoveryOfflineAccess(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		doc := Discovery("https://id.example.org", enabled)
		if slices.Contains(doc["scopes_supported"].([]string), "offline_access") != enabled || slices.Contains(doc["grant_types_supported"].([]string), "refresh_token") != enabled {
			t.Fatalf("offline_access 声明不一致 enabled=%v", enabled)
		}
	}
}

func TestOptionalClaimsOmitted(t *testing.T) {
	for _, item := range []struct {
		value any
		want  string
	}{
		{UserInfoResult{Sub: "42"}, `{"sub":"42"}`},
		{TokenResult{TokenType: "Bearer", AccessToken: "sample", ExpiresIn: 60, Scope: "openid"}, `{"token_type":"Bearer","access_token":"sample","expires_in":60,"scope":"openid"}`},
	} {
		got, err := json.Marshal(item.value)
		if err != nil || string(got) != item.want {
			t.Fatalf("响应字段不符合约定 %s %v", got, err)
		}
	}
}
