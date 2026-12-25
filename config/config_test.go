package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testPasswordHash      = "$2a$10$8ZG7aJi1o1S0O6RQkZYFL.zVaPdkswRlbC6DGJb9Ro.MVQ.uGsTCK"
	testHeadscaleHash     = "$2a$10$eSo79Tbs68VL8d/dLjw4ReBeq4MsX01Ron17Ua1oT8hz3ilJrU30u"
	testHeadplaneHash     = "$2a$10$rzYBl3y7Jle0odqPzhk3xuqslR4c43wubgDMzlzYT/ROOaequfOOq"
	testHeadscaleRedirect = "https://47.113.226.35:44333/oidc/callback"
	testHeadplaneRedirect = "https://hdui.tangzhuohao.top/admin/oidc/callback"
)

func validConfig() *Config {
	return &Config{
		User: &UserConfig{
			Sub:           "tangzhuohao",
			Username:      "tangzhuohao",
			Email:         "tangzhuohao@hotmail.com",
			EmailVerified: true,
			Name:          "tangzhuohao",
			PasswordHash:  testPasswordHash,
		},
		Clients: []ClientConfig{
			{
				ID:           "headscale",
				SecretHash:   testHeadscaleHash,
				RedirectURIs: []string{testHeadscaleRedirect},
				AuthMethod:   AuthMethodBasic,
				Scopes:       []string{"openid", "profile", "email"},
			},
			{
				ID:           "headplane",
				SecretHash:   testHeadplaneHash,
				RedirectURIs: []string{testHeadplaneRedirect},
				AuthMethod:   AuthMethodPost,
				Scopes:       []string{"openid", "profile", "email"},
			},
		},
		PostLogoutRedirectURIs: []string{},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

func TestParseValidConfig(t *testing.T) {
	cfg, err := Parse(mustJSON(t, validConfig()))
	if err != nil {
		t.Fatalf("Parse valid config: %v", err)
	}
	if cfg.User == nil || cfg.User.Sub != "tangzhuohao" {
		t.Fatalf("unexpected user: %+v", cfg.User)
	}
	if len(cfg.Clients) != 2 || cfg.Clients[0].ID != "headscale" || cfg.Clients[1].ID != "headplane" {
		t.Fatalf("unexpected clients: %+v", cfg.Clients)
	}
}

func TestParseWithoutPostLogoutRedirectURIs(t *testing.T) {
	cfg := validConfig()
	raw := map[string]any{
		"user":    cfg.User,
		"clients": cfg.Clients,
	}
	if _, err := Parse(mustJSON(t, raw)); err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

func TestLoadFileMissing(t *testing.T) {
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestParseRejectsInvalidConfigs(t *testing.T) {
	valid := validConfig()
	validJSON := func() map[string]any {
		var m map[string]any
		if err := json.Unmarshal(mustJSON(t, valid), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Deep copy helper via marshal/unmarshal.
	clone := func() *Config {
		var c Config
		if err := json.Unmarshal(mustJSON(t, valid), &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}

	tests := []struct {
		name    string
		mutate  func() ([]byte, error)
		wantSub string
	}{
		{
			name: "missing user (zero users)",
			mutate: func() ([]byte, error) {
				m := validJSON()
				delete(m, "user")
				return json.Marshal(m)
			},
			wantSub: "exactly one user",
		},
		{
			name: "duplicate user (two users)",
			mutate: func() ([]byte, error) {
				b := mustJSON(t, valid)
				u := mustJSON(t, valid.User)
				// Inject a second "user" key into the top-level object.
				insert := []byte(`"user":` + string(u) + `,`)
				return append(append([]byte("{"), insert...), b[1:]...), nil
			},
			wantSub: "exactly one user",
		},
		{
			name: "unknown users field",
			mutate: func() ([]byte, error) {
				m := validJSON()
				m["users"] = []any{valid.User, valid.User}
				return json.Marshal(m)
			},
			wantSub: "unknown field",
		},
		{
			name: "invalid email",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Email = "not-an-email"
				return json.Marshal(c)
			},
			wantSub: "email",
		},
		{
			name: "email with display name",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Email = "Tang <tangzhuohao@hotmail.com>"
				return json.Marshal(c)
			},
			wantSub: "email",
		},
		{
			name: "username too short",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Username = "a"
				return json.Marshal(c)
			},
			wantSub: "username",
		},
		{
			name: "username starts with digit",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Username = "1tangzhuohao"
				return json.Marshal(c)
			},
			wantSub: "username",
		},
		{
			name: "username invalid character",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Username = "tang zhuo"
				return json.Marshal(c)
			},
			wantSub: "username",
		},
		{
			name: "username two at signs",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Username = "a@b@c"
				return json.Marshal(c)
			},
			wantSub: "username",
		},
		{
			name: "plaintext password",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.PasswordHash = "plaintext-password"
				return json.Marshal(c)
			},
			wantSub: "bcrypt",
		},
		{
			name: "hash placeholder",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.PasswordHash = "$2a$12$REPLACE_WITH_BCRYPT_OR_ARGON2_HASH"
				return json.Marshal(c)
			},
			wantSub: "bcrypt",
		},
		{
			name: "empty sub",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Sub = ""
				return json.Marshal(c)
			},
			wantSub: "sub",
		},
		{
			name: "padded name",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.Name = " tangzhuohao"
				return json.Marshal(c)
			},
			wantSub: "name",
		},
		{
			name: "email not verified",
			mutate: func() ([]byte, error) {
				c := clone()
				c.User.EmailVerified = false
				return json.Marshal(c)
			},
			wantSub: "email_verified",
		},
		{
			name: "http redirect URI",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].RedirectURIs = []string{"http://47.113.226.35:44333/oidc/callback"}
				return json.Marshal(c)
			},
			wantSub: "https",
		},
		{
			name: "wildcard redirect URI",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].RedirectURIs = []string{"https://*.tangzhuohao.top/callback"}
				return json.Marshal(c)
			},
			wantSub: "wildcard",
		},
		{
			name: "redirect URI with fragment",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].RedirectURIs = []string{"https://example.com/callback#frag"}
				return json.Marshal(c)
			},
			wantSub: "fragment",
		},
		{
			name: "duplicate redirect URI",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].RedirectURIs = []string{c.Clients[0].RedirectURIs[0], c.Clients[0].RedirectURIs[0]}
				return json.Marshal(c)
			},
			wantSub: "duplicate",
		},
		{
			name: "invalid scope",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].Scopes = []string{"openid", "phone"}
				return json.Marshal(c)
			},
			wantSub: "scope",
		},
		{
			name: "custom scope",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].Scopes = []string{"openid", "custom_scope:impersonate:tangzhuohao"}
				return json.Marshal(c)
			},
			wantSub: "scope",
		},
		{
			name: "missing openid scope",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].Scopes = []string{"profile", "email"}
				return json.Marshal(c)
			},
			wantSub: "openid",
		},
		{
			name: "unknown auth method",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].AuthMethod = "none"
				return json.Marshal(c)
			},
			wantSub: "auth_method",
		},
		{
			name: "plaintext client secret",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].SecretHash = "headscale-secret"
				return json.Marshal(c)
			},
			wantSub: "secret_hash",
		},
		{
			name: "duplicate client id",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[1].ID = c.Clients[0].ID
				return json.Marshal(c)
			},
			wantSub: "duplicate client id",
		},
		{
			name: "no clients",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients = nil
				return json.Marshal(c)
			},
			wantSub: "at least one client",
		},
		{
			name: "no redirect URIs",
			mutate: func() ([]byte, error) {
				c := clone()
				c.Clients[0].RedirectURIs = nil
				return json.Marshal(c)
			},
			wantSub: "redirect_uris",
		},
		{
			name: "invalid post logout redirect URI",
			mutate: func() ([]byte, error) {
				c := clone()
				c.PostLogoutRedirectURIs = []string{"http://example.com/logout"}
				return json.Marshal(c)
			},
			wantSub: "post_logout_redirect_uris",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := tt.mutate()
			if err != nil {
				t.Fatalf("mutate: %v", err)
			}
			_, err = Parse(data)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantSub)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.wantSub)
			}
		})
	}
}

func TestParseRejectsEmptyAndMalformedJSON(t *testing.T) {
	for _, input := range []string{"", "   ", "[]", "{", `{"user": {}} trailing`, "null"} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", input)
		}
	}
}

func TestValidateIssuer(t *testing.T) {
	valid := []string{
		"https://oidc.tangzhuohao.top",
		"https://example.com:8443",
	}
	for _, issuer := range valid {
		if err := ValidateIssuer(issuer); err != nil {
			t.Errorf("ValidateIssuer(%q) = %v, want nil", issuer, err)
		}
	}
	invalid := []string{
		"",
		"http://oidc.tangzhuohao.top",
		"https://oidc.tangzhuohao.top/",
		"https://oidc.tangzhuohao.top/path",
		"https://oidc.tangzhuohao.top?x=1",
		"https://oidc.tangzhuohao.top#frag",
		"https://user:pass@oidc.tangzhuohao.top",
		"https://",
		" https://oidc.tangzhuohao.top",
		"oidc.tangzhuohao.top",
	}
	for _, issuer := range invalid {
		if err := ValidateIssuer(issuer); err == nil {
			t.Errorf("ValidateIssuer(%q) = nil, want error", issuer)
		}
	}
}

func TestValidatePort(t *testing.T) {
	for _, port := range []string{"80", "443", "8080", "65535", "1"} {
		if err := ValidatePort(port); err != nil {
			t.Errorf("ValidatePort(%q) = %v, want nil", port, err)
		}
	}
	for _, port := range []string{"", "0", "65536", "-1", "+80", "080", "abc", " 80", "80 "} {
		if err := ValidatePort(port); err == nil {
			t.Errorf("ValidatePort(%q) = nil, want error", port)
		}
	}
}

func TestLoadFromEnv(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, mustJSON(t, validConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ensure legacy vars are not present.
	for _, key := range []string{"USERS_FILE", "REDIRECT_URI", "CLIENT_ID", "CLIENT_SECRET", "PORT"} {
		old, existed := os.LookupEnv(key)
		_ = os.Unsetenv(key)
		if existed {
			t.Cleanup(func() { _ = os.Setenv(key, old) })
		}
	}
	t.Setenv("ISSUER", "https://oidc.tangzhuohao.top")
	t.Setenv("CONFIG_FILE", configPath)
	t.Setenv("SIGNING_KEY_FILE", "/data/signing-key.pem")
	t.Setenv("TOKEN_KEY_FILE", "/data/token.key")
	t.Setenv("COOKIE_KEY_FILE", "/data/cookie.key")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv: %v", err)
	}
	if cfg.Port != DefaultPort || cfg.ListenAddr() != ":80" {
		t.Fatalf("unexpected port/addr: %q %q", cfg.Port, cfg.ListenAddr())
	}
	if cfg.Issuer != "https://oidc.tangzhuohao.top" || cfg.User.Sub != "tangzhuohao" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	t.Setenv("PORT", "8080")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv with PORT: %v", err)
	}
	if cfg.Port != "8080" {
		t.Fatalf("unexpected port: %q", cfg.Port)
	}

	t.Setenv("ISSUER", "")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error for missing ISSUER")
	}
	t.Setenv("ISSUER", "https://oidc.tangzhuohao.top")
	t.Setenv("USERS_FILE", "/data/user.json")
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "USERS_FILE") {
		t.Fatalf("expected legacy env error, got %v", err)
	}
}

func TestSigningKeyPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	pemData := pem.EncodeToMemory(block)
	parsed, kid, err := ParseSigningKeyPEM(pemData)
	if err != nil {
		t.Fatalf("ParseSigningKeyPEM: %v", err)
	}
	if parsed.N.Cmp(key.N) != 0 {
		t.Fatal("parsed key mismatch")
	}
	if kid == "" || len(kid) != 43 {
		t.Fatalf("unexpected kid %q", kid)
	}
	_, kid2, err := ParseSigningKeyPEM(pemData)
	if err != nil || kid2 != kid {
		t.Fatalf("kid not stable: %q vs %q, err=%v", kid, kid2, err)
	}

	// PKCS#8 should also parse and yield the same kid.
	der8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block8 := &pem.Block{Type: "PRIVATE KEY", Bytes: der8}
	_, kid8, err := ParseSigningKeyPEM(pem.EncodeToMemory(block8))
	if err != nil || kid8 != kid {
		t.Fatalf("PKCS#8 kid mismatch: %q vs %q, err=%v", kid8, kid, err)
	}

	// Too small.
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)})
	if _, _, err := ParseSigningKeyPEM(smallPEM); err == nil {
		t.Fatal("expected error for 1024-bit key")
	}
	if _, _, err := ParseSigningKeyPEM([]byte("not pem")); err == nil {
		t.Fatal("expected error for non-PEM")
	}
}

func TestParseRandomKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	for name, input := range map[string][]byte{
		"raw":         raw,
		"base64":      []byte(base64.StdEncoding.EncodeToString(raw) + "\n"),
		"base64url":   []byte(base64.RawURLEncoding.EncodeToString(raw)),
		"raw newline": append(append([]byte(nil), raw...), '\n'),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRandomKey(input)
			if err != nil {
				t.Fatalf("ParseRandomKey: %v", err)
			}
			if string(got) != string(raw) {
				t.Fatalf("key mismatch: got %x want %x", got, raw)
			}
		})
	}
	for _, input := range [][]byte{nil, []byte("short"), []byte(base64.StdEncoding.EncodeToString(raw[:31])), []byte("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")} {
		if _, err := ParseRandomKey(input); err == nil {
			t.Errorf("ParseRandomKey(%q) succeeded, want error", input)
		}
	}
}
