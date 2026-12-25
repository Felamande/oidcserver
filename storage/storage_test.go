package storage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/Felamande/oidcserver/config"
)

const (
	testPassword          = "test-password"
	testPasswordHash      = "$2a$10$8ZG7aJi1o1S0O6RQkZYFL.zVaPdkswRlbC6DGJb9Ro.MVQ.uGsTCK"
	testHeadscaleSecret   = "headscale-secret"
	testHeadscaleHash     = "$2a$10$eSo79Tbs68VL8d/dLjw4ReBeq4MsX01Ron17Ua1oT8hz3ilJrU30u"
	testHeadplaneSecret   = "headplane-secret"
	testHeadplaneHash     = "$2a$10$rzYBl3y7Jle0odqPzhk3xuqslR4c43wubgDMzlzYT/ROOaequfOOq"
	testHeadscaleRedirect = "https://47.113.226.35:44333/oidc/callback"
	testHeadplaneRedirect = "https://hdui.tangzhuohao.top/admin/oidc/callback"
	testVerifier          = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func testConfig() *config.Config {
	return &config.Config{
		User: &config.UserConfig{
			Sub:           "tangzhuohao",
			Username:      "tangzhuohao",
			Email:         "tangzhuohao@hotmail.com",
			EmailVerified: true,
			Name:          "tangzhuohao",
			PasswordHash:  testPasswordHash,
		},
		Clients: []config.ClientConfig{
			{
				ID:           "headscale",
				SecretHash:   testHeadscaleHash,
				RedirectURIs: []string{testHeadscaleRedirect},
				AuthMethod:   config.AuthMethodBasic,
				Scopes:       []string{"openid", "profile", "email"},
			},
			{
				ID:           "headplane",
				SecretHash:   testHeadplaneHash,
				RedirectURIs: []string{testHeadplaneRedirect},
				AuthMethod:   config.AuthMethodPost,
				Scopes:       []string{"openid", "profile", "email"},
			},
		},
		PostLogoutRedirectURIs: []string{},
	}
}

func newTestStorage(t *testing.T) *Storage {
	t.Helper()
	cfg := testConfig()
	userStore, err := NewFixedUserStore(*cfg.User)
	if err != nil {
		t.Fatalf("NewFixedUserStore: %v", err)
	}
	clients, err := NewClients(cfg)
	if err != nil {
		t.Fatalf("NewClients: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	store, err := NewStorage(userStore, clients, key, "test-kid")
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

func validAuthRequest(clientID, redirect string) *oidc.AuthRequest {
	return &oidc.AuthRequest{
		ClientID:            clientID,
		RedirectURI:         redirect,
		ResponseType:        oidc.ResponseTypeCode,
		Scopes:              oidc.SpaceDelimitedArray{"openid", "profile", "email"},
		State:               "state-123",
		Nonce:               "nonce-123",
		CodeChallenge:       oidc.NewSHACodeChallenge(testVerifier),
		CodeChallengeMethod: oidc.CodeChallengeMethodS256,
	}
}

func completeAuthRequest(t *testing.T, store *Storage, clientID, redirect string) *AuthRequest {
	t.Helper()
	ar, err := store.CreateAuthRequest(context.Background(), validAuthRequest(clientID, redirect), "")
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	req := ar.(*AuthRequest)
	if err := store.CheckUsernamePassword("tangzhuohao", testPassword, req.ID); err != nil {
		t.Fatalf("CheckUsernamePassword: %v", err)
	}
	return req
}

func TestFixedUserStore(t *testing.T) {
	cfg := testConfig().User
	store, err := NewFixedUserStore(*cfg)
	if err != nil {
		t.Fatalf("NewFixedUserStore: %v", err)
	}
	if got := store.GetUserByID("tangzhuohao"); got == nil || got.Email != "tangzhuohao@hotmail.com" || got.Name != "tangzhuohao" {
		t.Fatalf("unexpected user: %+v", got)
	}
	if got := store.GetUserByID("other"); got != nil {
		t.Fatalf("unexpected user for other id: %+v", got)
	}
	if got := store.GetUserByID("tangzhuohao@hotmail.com"); got != nil {
		t.Fatalf("sub must not be email: %+v", got)
	}
	if !store.CheckPassword("tangzhuohao", testPassword) {
		t.Fatal("correct password rejected")
	}
	if store.CheckPassword("tangzhuohao", "wrong") {
		t.Fatal("wrong password accepted")
	}
	if store.CheckPassword("other", testPassword) {
		t.Fatal("wrong username accepted")
	}

	// Plaintext must never be accepted as password_hash.
	plain := *cfg
	plain.PasswordHash = testPassword
	if _, err := NewFixedUserStore(plain); err == nil {
		t.Fatal("plaintext password hash accepted")
	}
}

func TestCheckUsernamePasswordFlow(t *testing.T) {
	store := newTestStorage(t)
	ar, err := store.CreateAuthRequest(context.Background(), validAuthRequest("headscale", testHeadscaleRedirect), "")
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	req := ar.(*AuthRequest)
	if req.Done() {
		t.Fatal("new auth request should not be done")
	}
	if err := store.CheckUsernamePassword("tangzhuohao", "wrong", req.ID); err == nil {
		t.Fatal("wrong password accepted")
	}
	if req.Done() {
		t.Fatal("failed login marked request done")
	}
	if err := store.CheckUsernamePassword("tangzhuohao", testPassword, "missing-id"); err == nil {
		t.Fatal("missing request accepted")
	}
	before := time.Now()
	if err := store.CheckUsernamePassword("tangzhuohao", testPassword, req.ID); err != nil {
		t.Fatalf("CheckUsernamePassword: %v", err)
	}
	if !req.Done() || req.GetSubject() != "tangzhuohao" {
		t.Fatalf("request not completed: done=%v sub=%q", req.Done(), req.GetSubject())
	}
	if req.GetAuthTime().IsZero() || req.GetAuthTime().Before(before.Add(-time.Second)) {
		t.Fatalf("auth time not set: %v", req.GetAuthTime())
	}
	if amr := req.GetAMR(); len(amr) != 1 || amr[0] != "pwd" {
		t.Fatalf("unexpected amr: %v", amr)
	}
	// Completed requests cannot be re-authenticated.
	if err := store.CheckUsernamePassword("tangzhuohao", testPassword, req.ID); err == nil {
		t.Fatal("completed request accepted again")
	}
}

func TestCreateAuthRequestValidation(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()
	valid := func() *oidc.AuthRequest { return validAuthRequest("headscale", testHeadscaleRedirect) }

	if _, err := store.CreateAuthRequest(ctx, valid(), ""); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*oidc.AuthRequest)
	}{
		{"missing code_challenge", func(a *oidc.AuthRequest) { a.CodeChallenge = "" }},
		{"plain challenge method", func(a *oidc.AuthRequest) { a.CodeChallengeMethod = oidc.CodeChallengeMethodPlain }},
		{"missing challenge method", func(a *oidc.AuthRequest) { a.CodeChallengeMethod = "" }},
		{"malformed challenge", func(a *oidc.AuthRequest) { a.CodeChallenge = "short" }},
		{"missing state", func(a *oidc.AuthRequest) { a.State = "" }},
		{"missing nonce", func(a *oidc.AuthRequest) { a.Nonce = "" }},
		{"response_type token", func(a *oidc.AuthRequest) { a.ResponseType = oidc.ResponseTypeIDToken }},
		{"missing openid scope", func(a *oidc.AuthRequest) { a.Scopes = oidc.SpaceDelimitedArray{"profile", "email"} }},
		{"custom scope", func(a *oidc.AuthRequest) {
			a.Scopes = oidc.SpaceDelimitedArray{"openid", "custom_scope:impersonate:tangzhuohao"}
		}},
		{"unknown scope", func(a *oidc.AuthRequest) { a.Scopes = oidc.SpaceDelimitedArray{"openid", "phone"} }},
		{"duplicate scope", func(a *oidc.AuthRequest) { a.Scopes = oidc.SpaceDelimitedArray{"openid", "openid"} }},
		{"unknown client", func(a *oidc.AuthRequest) { a.ClientID = "unknown" }},
		{"unregistered redirect", func(a *oidc.AuthRequest) { a.RedirectURI = "https://evil.example/callback" }},
		{"http redirect", func(a *oidc.AuthRequest) { a.RedirectURI = "http://47.113.226.35:44333/oidc/callback" }},
		{"wrong client redirect", func(a *oidc.AuthRequest) { a.RedirectURI = testHeadplaneRedirect }},
		{"subdomain redirect trick", func(a *oidc.AuthRequest) {
			a.RedirectURI = "https://47.113.226.35.evil.example:44333/oidc/callback"
		}},
		{"trailing slash redirect", func(a *oidc.AuthRequest) { a.RedirectURI = testHeadscaleRedirect + "/" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := valid()
			tt.mutate(req)
			if _, err := store.CreateAuthRequest(ctx, req, ""); err == nil {
				t.Fatal("invalid auth request accepted")
			}
		})
	}
}

func TestPromptNoneRejected(t *testing.T) {
	store := newTestStorage(t)
	req := validAuthRequest("headscale", testHeadscaleRedirect)
	req.Prompt = oidc.SpaceDelimitedArray{oidc.PromptNone}
	if _, err := store.CreateAuthRequest(context.Background(), req, ""); err == nil {
		t.Fatal("prompt=none should be rejected")
	}
}

func TestClientConfigurationAndSecrets(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()

	headscale, ok := store.ClientByID("headscale")
	if !ok || headscale.AuthMethod() != oidc.AuthMethodBasic || headscale.AuthMethodName() != config.AuthMethodBasic {
		t.Fatalf("headscale client misconfigured: %+v", headscale)
	}
	headplane, ok := store.ClientByID("headplane")
	if !ok || headplane.AuthMethod() != oidc.AuthMethodPost || headplane.AuthMethodName() != config.AuthMethodPost {
		t.Fatalf("headplane client misconfigured: %+v", headplane)
	}
	for _, client := range []*Client{headscale, headplane} {
		if rt := client.ResponseTypes(); len(rt) != 1 || rt[0] != oidc.ResponseTypeCode {
			t.Errorf("%s response types: %v", client.GetID(), rt)
		}
		if gt := client.GrantTypes(); len(gt) != 1 || gt[0] != oidc.GrantTypeCode {
			t.Errorf("%s grant types: %v", client.GetID(), gt)
		}
		if client.ApplicationType() != op.ApplicationTypeWeb || client.DevMode() {
			t.Errorf("%s not a strict web client", client.GetID())
		}
		if !client.IDTokenUserinfoClaimsAssertion() {
			t.Errorf("%s ID token claims assertion disabled", client.GetID())
		}
		if _, ok := any(client).(op.HasRedirectGlobs); ok {
			t.Errorf("%s unexpectedly supports redirect globs", client.GetID())
		}
		if client.ClockSkew() != 0 {
			t.Errorf("%s clock skew = %v", client.GetID(), client.ClockSkew())
		}
		if client.IDTokenLifetime() != 10*time.Minute {
			t.Errorf("%s ID token lifetime = %v", client.GetID(), client.IDTokenLifetime())
		}
	}

	if err := store.AuthorizeClientIDSecret(ctx, "headscale", testHeadscaleSecret); err != nil {
		t.Fatalf("headscale secret rejected: %v", err)
	}
	if err := store.AuthorizeClientIDSecret(ctx, "headplane", testHeadplaneSecret); err != nil {
		t.Fatalf("headplane secret rejected: %v", err)
	}
	if err := store.AuthorizeClientIDSecret(ctx, "headscale", testHeadplaneSecret); err == nil {
		t.Fatal("cross-client secret accepted")
	}
	if err := store.AuthorizeClientIDSecret(ctx, "headplane", testHeadscaleSecret); err == nil {
		t.Fatal("cross-client secret accepted")
	}
	if err := store.AuthorizeClientIDSecret(ctx, "headscale", ""); err == nil {
		t.Fatal("empty secret accepted")
	}
	if err := store.AuthorizeClientIDSecret(ctx, "unknown", testHeadscaleSecret); err == nil {
		t.Fatal("unknown client accepted")
	}
}

func TestRedirectURIExactMatching(t *testing.T) {
	store := newTestStorage(t)
	client, _ := store.ClientByID("headscale")
	exact := []string{testHeadscaleRedirect}
	for _, uri := range exact {
		if !client.HasRedirectURI(uri) {
			t.Errorf("expected exact URI %q accepted", uri)
		}
	}
	for _, uri := range []string{
		testHeadscaleRedirect + "/",
		testHeadscaleRedirect + "?x=1",
		"http://47.113.226.35:44333/oidc/callback",
		"https://47.113.226.35:44333/oidc/callback/../callback",
		"https://47.113.226.35:44333/OIDC/callback",
		"https://47.113.226.35:44334/oidc/callback",
		testHeadplaneRedirect,
	} {
		if client.HasRedirectURI(uri) {
			t.Errorf("unexpected redirect URI %q accepted", uri)
		}
	}
}

func TestAuthCodeSingleUseAndPKCE(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()
	req := completeAuthRequest(t, store, "headscale", testHeadscaleRedirect)
	code := "test-code"
	if err := store.SaveAuthCode(ctx, req.ID, code); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	if err := store.VerifyCodePKCE(code, "wrong-verifier"); err == nil {
		t.Fatal("wrong verifier accepted")
	}
	// Failed verifier attempt consumes the code.
	if err := store.VerifyCodePKCE(code, testVerifier); err == nil {
		t.Fatal("code still usable after failed verifier")
	}

	req2 := completeAuthRequest(t, store, "headscale", testHeadscaleRedirect)
	code2 := "test-code-2"
	if err := store.SaveAuthCode(ctx, req2.ID, code2); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	if err := store.VerifyCodePKCE(code2, testVerifier); err != nil {
		t.Fatalf("correct verifier rejected: %v", err)
	}
	got, err := store.AuthRequestByCode(ctx, code2)
	if err != nil {
		t.Fatalf("AuthRequestByCode: %v", err)
	}
	if got.GetID() != req2.ID {
		t.Fatalf("unexpected auth request: %q vs %q", got.GetID(), req2.ID)
	}
	if _, err := store.AuthRequestByCode(ctx, code2); err == nil {
		t.Fatal("code replay accepted")
	}
}

func TestSaveAuthCodeRequiresCompletedRequest(t *testing.T) {
	store := newTestStorage(t)
	ar, err := store.CreateAuthRequest(context.Background(), validAuthRequest("headscale", testHeadscaleRedirect), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAuthCode(context.Background(), ar.GetID(), "code"); err == nil {
		t.Fatal("code issued for incomplete request")
	}
}

func TestExpiryAndCleanup(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()
	current := time.Now()
	store.now = func() time.Time { return current }

	// Auth request expiry (10 minutes).
	ar, err := store.CreateAuthRequest(ctx, validAuthRequest("headscale", testHeadscaleRedirect), "")
	if err != nil {
		t.Fatal(err)
	}
	req := ar.(*AuthRequest)
	current = current.Add(AuthRequestTTL + time.Second)
	if _, err := store.AuthRequestByID(ctx, req.ID); err == nil {
		t.Fatal("expired auth request returned")
	}

	// Code expiry (60 seconds).
	current = time.Now()
	req = completeAuthRequest(t, store, "headscale", testHeadscaleRedirect)
	code := "expiring-code"
	if err := store.SaveAuthCode(ctx, req.ID, code); err != nil {
		t.Fatal(err)
	}
	current = current.Add(AuthCodeTTL + time.Second)
	if err := store.VerifyCodePKCE(code, testVerifier); err == nil {
		t.Fatal("expired code accepted")
	}

	// Access token expiry (5 minutes).
	current = time.Now()
	req = completeAuthRequest(t, store, "headscale", testHeadscaleRedirect)
	code = "token-code"
	if err := store.SaveAuthCode(ctx, req.ID, code); err != nil {
		t.Fatal(err)
	}
	authReq, err := store.AuthRequestByCode(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	tokenID, exp, err := store.CreateAccessToken(ctx, authReq)
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	if !exp.Equal(current.Add(AccessTokenTTL)) {
		t.Fatalf("expiration = %v, want %v", exp, current.Add(AccessTokenTTL))
	}
	info := new(oidc.UserInfo)
	if err := store.SetUserinfoFromToken(ctx, info, tokenID, "tangzhuohao", ""); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	current = current.Add(AccessTokenTTL + time.Second)
	if err := store.SetUserinfoFromToken(ctx, info, tokenID, "tangzhuohao", ""); err == nil {
		t.Fatal("expired access token accepted")
	}

	// Cleanup removes expired state.
	current = time.Now()
	ar, err = store.CreateAuthRequest(ctx, validAuthRequest("headplane", testHeadplaneRedirect), "")
	if err != nil {
		t.Fatal(err)
	}
	req = ar.(*AuthRequest)
	if err := store.CheckUsernamePassword("tangzhuohao", testPassword, req.ID); err != nil {
		t.Fatal(err)
	}
	code = "cleanup-code"
	if err := store.SaveAuthCode(ctx, req.ID, code); err != nil {
		t.Fatal(err)
	}
	authReq, err = store.AuthRequestByCode(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	tokenID, _, err = store.CreateAccessToken(ctx, authReq)
	if err != nil {
		t.Fatal(err)
	}
	current = current.Add(2 * time.Hour)
	store.cleanupExpired()
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.authRequests) != 0 || len(store.codes) != 0 || len(store.tokens) != 0 {
		t.Fatalf("expired state not cleaned: requests=%d codes=%d tokens=%d", len(store.authRequests), len(store.codes), len(store.tokens))
	}
	_ = tokenID
}

func TestAccessTokenFlowAndUserInfo(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()
	req := completeAuthRequest(t, store, "headplane", testHeadplaneRedirect)
	if err := store.SaveAuthCode(ctx, req.ID, "code-1"); err != nil {
		t.Fatal(err)
	}
	authReq, err := store.AuthRequestByCode(ctx, "code-1")
	if err != nil {
		t.Fatal(err)
	}
	tokenID, _, err := store.CreateAccessToken(ctx, authReq)
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}

	info := new(oidc.UserInfo)
	if err := store.SetUserinfoFromToken(ctx, info, tokenID, "tangzhuohao", "https://example.com"); err != nil {
		t.Fatalf("SetUserinfoFromToken: %v", err)
	}
	if info.Subject != "tangzhuohao" || info.Email != "tangzhuohao@hotmail.com" || !bool(info.EmailVerified) {
		t.Fatalf("unexpected userinfo: %+v", info)
	}
	if info.PreferredUsername != "tangzhuohao" || info.Name != "tangzhuohao" {
		t.Fatalf("unexpected profile: %+v", info)
	}
	if strings.HasPrefix(info.Name, " ") {
		t.Fatalf("name has leading space: %q", info.Name)
	}

	// Subject mismatch and unknown token must fail.
	if err := store.SetUserinfoFromToken(ctx, info, tokenID, "other", ""); err == nil {
		t.Fatal("subject mismatch accepted")
	}
	if err := store.SetUserinfoFromToken(ctx, info, "missing-token", "tangzhuohao", ""); err == nil {
		t.Fatal("unknown token accepted")
	}
}

func TestRefreshTokenUnsupported(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()
	if _, _, _, err := store.CreateAccessAndRefreshTokens(ctx, nil, ""); err == nil {
		t.Fatal("refresh token issued")
	}
	if _, err := store.TokenRequestByRefreshToken(ctx, "token"); err == nil {
		t.Fatal("refresh token request accepted")
	}
	if _, _, err := store.GetRefreshTokenInfo(ctx, "headscale", "token"); !errors.Is(err, op.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

func TestCreateAccessTokenRejectsInvalidRequests(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()

	if _, _, err := store.CreateAccessToken(ctx, &oidc.JWTTokenRequest{Subject: "tangzhuohao"}); err == nil {
		t.Fatal("JWT token request accepted")
	}

	ar, err := store.CreateAuthRequest(ctx, validAuthRequest("headscale", testHeadscaleRedirect), "")
	if err != nil {
		t.Fatal(err)
	}
	req := ar.(*AuthRequest)
	// Not done yet.
	if _, _, err := store.CreateAccessToken(ctx, req); err == nil {
		t.Fatal("token issued for incomplete request")
	}
	if err := store.AuthRequestDone(req.ID); err != nil {
		t.Fatal(err)
	}
	// Done but no subject.
	if _, _, err := store.CreateAccessToken(ctx, req); err == nil {
		t.Fatal("token issued without subject")
	}
}

func TestKeySetStable(t *testing.T) {
	store := newTestStorage(t)
	ctx := context.Background()
	keys, err := store.KeySet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].ID() != "test-kid" || keys[0].Algorithm() != "RS256" || keys[0].Use() != "sig" {
		t.Fatalf("unexpected key metadata: id=%q alg=%q use=%q", keys[0].ID(), keys[0].Algorithm(), keys[0].Use())
	}
	sk, err := store.SigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sk.ID() != "test-kid" {
		t.Fatalf("signing key id mismatch: %q", sk.ID())
	}
	algs, err := store.SignatureAlgorithms(ctx)
	if err != nil || len(algs) != 1 || algs[0] != "RS256" {
		t.Fatalf("unexpected algorithms: %v err=%v", algs, err)
	}
}
