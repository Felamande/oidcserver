package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/Felamande/oidcserver/config"
	"github.com/Felamande/oidcserver/storage"
)

const (
	itPassword          = "test-password"
	itPasswordHash      = "$2a$10$8ZG7aJi1o1S0O6RQkZYFL.zVaPdkswRlbC6DGJb9Ro.MVQ.uGsTCK"
	itHeadscaleSecret   = "headscale-secret"
	itHeadscaleHash     = "$2a$10$eSo79Tbs68VL8d/dLjw4ReBeq4MsX01Ron17Ua1oT8hz3ilJrU30u"
	itHeadplaneSecret   = "headplane-secret"
	itHeadplaneHash     = "$2a$10$rzYBl3y7Jle0odqPzhk3xuqslR4c43wubgDMzlzYT/ROOaequfOOq"
	itHeadscaleRedirect = "https://47.113.226.35:44333/oidc/callback"
	itHeadplaneRedirect = "https://hdui.tangzhuohao.top/admin/oidc/callback"
	itIssuer            = "https://oidc.tangzhuohao.top"
	itVerifier          = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	itState             = "state-1234567890"
	itNonce             = "nonce-1234567890"
)

var csrfPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

type testEnv struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
	store  *storage.Storage
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	cfg := &config.Config{
		User: &config.UserConfig{
			Sub:           "tangzhuohao",
			Username:      "tangzhuohao",
			Email:         "tangzhuohao@hotmail.com",
			EmailVerified: true,
			Name:          "tangzhuohao",
			PasswordHash:  itPasswordHash,
		},
		Clients: []config.ClientConfig{
			{
				ID:           "headscale",
				SecretHash:   itHeadscaleHash,
				RedirectURIs: []string{itHeadscaleRedirect},
				AuthMethod:   config.AuthMethodBasic,
				Scopes:       []string{"openid", "profile", "email"},
			},
			{
				ID:           "headplane",
				SecretHash:   itHeadplaneHash,
				RedirectURIs: []string{itHeadplaneRedirect},
				AuthMethod:   config.AuthMethodPost,
				Scopes:       []string{"openid", "profile", "email"},
			},
		},
	}
	userStore, err := storage.NewFixedUserStore(*cfg.User)
	if err != nil {
		t.Fatal(err)
	}
	clients, err := storage.NewClients(cfg)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.NewStorage(userStore, clients, key, "stable-test-kid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)

	var cryptoKey [32]byte
	for i := range cryptoKey {
		cryptoKey[i] = byte(i + 1)
	}
	cookieKey := make([]byte, 32)
	for i := range cookieKey {
		cookieKey[i] = byte(255 - i)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	router, err := SetupServer(itIssuer, cryptoKey, cookieKey, store, logger)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &testEnv{t: t, server: server, client: client, store: store}
}

func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return body
}

func (e *testEnv) get(path string) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.server.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func (e *testEnv) postForm(path string, form url.Values) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.server.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func baseAuthorizeParams(clientID, redirectURI string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {itState},
		"nonce":                 {itNonce},
		"code_challenge":        {oidc.NewSHACodeChallenge(itVerifier)},
		"code_challenge_method": {"S256"},
	}
}

type loginSession struct {
	authRequestID string
	csrf          string
	loginPath     string
	loginResp     *http.Response
	body          []byte
}

func (e *testEnv) beginLogin(clientID, redirectURI string, extra url.Values) *loginSession {
	e.t.Helper()
	params := baseAuthorizeParams(clientID, redirectURI)
	for k, vals := range extra {
		params[k] = vals
	}
	resp := e.get("/auth?" + params.Encode())
	readBody(e.t, resp)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize status = %d, want 302", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		e.t.Fatalf("parse login redirect: %v", err)
	}
	if parsed.Path != "/login/username" {
		e.t.Fatalf("login redirect path = %q", parsed.Path)
	}
	authRequestID := parsed.Query().Get("authRequestID")
	if authRequestID == "" {
		e.t.Fatal("missing authRequestID in login redirect")
	}

	loginResp := e.get(parsed.RequestURI())
	body := readBody(e.t, loginResp)
	if loginResp.StatusCode != http.StatusOK {
		e.t.Fatalf("GET login status = %d, want 200: %s", loginResp.StatusCode, body)
	}
	m := csrfPattern.FindSubmatch(body)
	if len(m) != 2 {
		e.t.Fatalf("csrf token not found in login page: %s", body)
	}
	return &loginSession{
		authRequestID: authRequestID,
		csrf:          string(m[1]),
		loginPath:     parsed.RequestURI(),
		loginResp:     loginResp,
		body:          body,
	}
}

func (e *testEnv) submitLogin(csrf, password string) *http.Response {
	e.t.Helper()
	return e.postForm("/login/username", url.Values{
		"csrf_token": {csrf},
		"password":   {password},
	})
}

func (e *testEnv) loginAndGetCode(clientID, redirectURI string, extra url.Values) (code string, session *loginSession) {
	e.t.Helper()
	session = e.beginLogin(clientID, redirectURI, extra)
	resp := e.submitLogin(session.csrf, itPassword)
	body := readBody(e.t, resp)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("login POST status = %d, want 302: %s", resp.StatusCode, body)
	}
	callbackLocation := resp.Header.Get("Location")
	callbackURL, err := url.Parse(callbackLocation)
	if err != nil {
		e.t.Fatalf("parse callback redirect: %v", err)
	}
	if callbackURL.Path != "/auth/callback" {
		e.t.Fatalf("callback path = %q, want /auth/callback", callbackURL.Path)
	}
	callbackResp := e.get(callbackURL.RequestURI())
	readBody(e.t, callbackResp)
	if callbackResp.StatusCode != http.StatusFound {
		e.t.Fatalf("callback status = %d, want 302", callbackResp.StatusCode)
	}
	final, err := url.Parse(callbackResp.Header.Get("Location"))
	if err != nil {
		e.t.Fatalf("parse final redirect: %v", err)
	}
	if final.Scheme+"://"+final.Host+final.Path != redirectURI {
		e.t.Fatalf("final redirect = %q, want %q", final.String(), redirectURI)
	}
	if got := final.Query().Get("state"); got != itState {
		e.t.Fatalf("state = %q, want %q", got, itState)
	}
	code = final.Query().Get("code")
	if code == "" {
		e.t.Fatal("missing code in final redirect")
	}
	return code, session
}

type tokenResponse struct {
	status int
	body   map[string]any
	raw    string
	header http.Header
}

func (e *testEnv) tokenRequest(clientID, clientSecret, redirectURI, code, verifier string, style string) tokenResponse {
	e.t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	switch style {
	case "basic":
		if clientID != "" {
			form.Set("client_id", clientID)
		}
	case "post":
		form.Set("client_id", clientID)
		form.Set("client_secret", clientSecret)
	case "none":
	default:
		e.t.Fatalf("unknown auth style %q", style)
	}
	req, err := http.NewRequest(http.MethodPost, e.server.URL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if style == "basic" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(clientSecret))
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("token request: %v", err)
	}
	body := readBody(e.t, resp)
	out := tokenResponse{status: resp.StatusCode, raw: string(body), header: resp.Header}
	_ = json.Unmarshal(body, &out.body)
	return out
}

func (e *testEnv) exchangeHeadscale(code string) tokenResponse {
	e.t.Helper()
	return e.tokenRequest("headscale", itHeadscaleSecret, itHeadscaleRedirect, code, itVerifier, "basic")
}

func (e *testEnv) exchangeHeadplane(code string) tokenResponse {
	e.t.Helper()
	return e.tokenRequest("headplane", itHeadplaneSecret, itHeadplaneRedirect, code, itVerifier, "post")
}

func decodeJWTPart(t *testing.T, part string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		t.Fatalf("decode JWT part: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal JWT part: %v", err)
	}
	return out
}

func (e *testEnv) verifyIDToken(clientID, rawToken, nonce string) map[string]any {
	e.t.Helper()
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		e.t.Fatalf("ID token does not have 3 parts: %d", len(parts))
	}
	header := decodeJWTPart(e.t, parts[0])
	claims := decodeJWTPart(e.t, parts[1])

	if header["alg"] != "RS256" {
		e.t.Fatalf("ID token alg = %v, want RS256", header["alg"])
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		e.t.Fatal("ID token missing kid")
	}

	// Fetch JWKS and verify signature + kid stability.
	keysResp := e.get("/keys")
	keysBody := readBody(e.t, keysResp)
	if keysResp.StatusCode != http.StatusOK {
		e.t.Fatalf("keys status = %d", keysResp.StatusCode)
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(keysBody, &jwks); err != nil {
		e.t.Fatalf("decode JWKS: %v", err)
	}
	matched := jwks.Key(kid)
	if len(matched) != 1 {
		e.t.Fatalf("JWKS contains %d keys for kid %q, want 1", len(matched), kid)
	}
	if matched[0].Algorithm != "RS256" || matched[0].Use != "sig" {
		e.t.Fatalf("unexpected JWK metadata: alg=%q use=%q", matched[0].Algorithm, matched[0].Use)
	}
	jws, err := jose.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		e.t.Fatalf("parse ID token: %v", err)
	}
	payload, err := jws.Verify(matched[0].Key)
	if err != nil {
		e.t.Fatalf("verify ID token signature: %v", err)
	}
	if string(payload) != parts[1] && !jsonEqual(e.t, payload, claims) {
		e.t.Fatal("verified payload differs from decoded claims")
	}

	if claims["iss"] != itIssuer {
		e.t.Errorf("iss = %v, want %q", claims["iss"], itIssuer)
	}
	aud, ok := claims["aud"].([]any)
	if !ok || len(aud) != 1 || aud[0] != clientID {
		e.t.Errorf("aud = %v, want [%s]", claims["aud"], clientID)
	}
	if claims["sub"] != "tangzhuohao" {
		e.t.Errorf("sub = %v, want tangzhuohao", claims["sub"])
	}
	if claims["nonce"] != nonce {
		e.t.Errorf("nonce = %v, want %q", claims["nonce"], nonce)
	}
	if claims["email"] != "tangzhuohao@hotmail.com" {
		e.t.Errorf("email = %v", claims["email"])
	}
	if v, ok := claims["email_verified"].(bool); !ok || !v {
		e.t.Errorf("email_verified = %#v, want JSON boolean true", claims["email_verified"])
	}
	if claims["preferred_username"] != "tangzhuohao" {
		e.t.Errorf("preferred_username = %v", claims["preferred_username"])
	}
	name, _ := claims["name"].(string)
	if name != "tangzhuohao" {
		e.t.Errorf("name = %q, want %q without leading space", name, "tangzhuohao")
	}
	if strings.HasPrefix(name, " ") {
		e.t.Errorf("name has leading space: %q", name)
	}
	if authTime, ok := claims["auth_time"].(float64); !ok || authTime <= 0 {
		e.t.Errorf("auth_time = %v, want positive number", claims["auth_time"])
	}
	amr, ok := claims["amr"].([]any)
	if !ok || len(amr) != 1 || amr[0] != "pwd" {
		e.t.Errorf("amr = %v, want [pwd]", claims["amr"])
	}
	if exp, ok := claims["exp"].(float64); !ok || exp <= float64(time.Now().Unix())-60 {
		e.t.Errorf("exp = %v, want in the future", claims["exp"])
	}
	if iat, ok := claims["iat"].(float64); !ok || iat <= 0 {
		e.t.Errorf("iat = %v, want positive", claims["iat"])
	}
	return claims
}

func jsonEqual(t *testing.T, a []byte, b map[string]any) bool {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(a, &m); err != nil {
		return false
	}
	aj, _ := json.Marshal(m)
	bj, _ := json.Marshal(b)
	return string(aj) == string(bj)
}

func TestDiscovery(t *testing.T) {
	e := newTestEnv(t)
	resp := e.get("/.well-known/openid-configuration")
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}

	expectedKeys := map[string]bool{
		"issuer": true, "authorization_endpoint": true, "token_endpoint": true,
		"userinfo_endpoint": true, "jwks_uri": true, "response_types_supported": true,
		"grant_types_supported": true, "subject_types_supported": true,
		"id_token_signing_alg_values_supported": true, "scopes_supported": true,
		"token_endpoint_auth_methods_supported": true, "claims_supported": true,
		"code_challenge_methods_supported": true, "request_parameter_supported": true,
	}
	for key := range doc {
		if !expectedKeys[key] {
			t.Errorf("unexpected discovery key %q", key)
		}
	}
	for key := range expectedKeys {
		if _, ok := doc[key]; !ok {
			t.Errorf("missing discovery key %q", key)
		}
	}
	if doc["issuer"] != itIssuer {
		t.Errorf("issuer = %v", doc["issuer"])
	}
	if doc["authorization_endpoint"] != itIssuer+"/auth" ||
		doc["token_endpoint"] != itIssuer+"/oauth/token" ||
		doc["userinfo_endpoint"] != itIssuer+"/userinfo" ||
		doc["jwks_uri"] != itIssuer+"/keys" {
		t.Errorf("unexpected endpoints: %v", doc)
	}
	assertStringSlice(t, doc["response_types_supported"], []string{"code"})
	assertStringSlice(t, doc["grant_types_supported"], []string{"authorization_code"})
	assertStringSlice(t, doc["code_challenge_methods_supported"], []string{"S256"})
	assertStringSlice(t, doc["token_endpoint_auth_methods_supported"], []string{"client_secret_basic", "client_secret_post"})
	assertStringSlice(t, doc["scopes_supported"], []string{"openid", "profile", "email"})
	if doc["request_parameter_supported"] != false {
		t.Errorf("request_parameter_supported = %v, want false", doc["request_parameter_supported"])
	}

	for _, forbidden := range []string{
		"introspection_endpoint", "revocation_endpoint", "end_session_endpoint",
		"device_authorization_endpoint",
		"request_object_signing_alg_values_supported",
		"token_endpoint_auth_signing_alg_values_supported",
		"introspection_endpoint_auth_methods_supported",
		"revocation_endpoint_auth_methods_supported",
	} {
		if _, ok := doc[forbidden]; ok {
			t.Errorf("discovery must not include %q", forbidden)
		}
	}
}

func assertStringSlice(t *testing.T, got any, want []string) {
	t.Helper()
	values, ok := got.([]any)
	if !ok {
		t.Errorf("value %v is not an array", got)
		return
	}
	if len(values) != len(want) {
		t.Errorf("got %v, want %v", values, want)
		return
	}
	for i, wantValue := range want {
		if values[i] != wantValue {
			t.Errorf("index %d: got %v, want %q", i, values[i], wantValue)
		}
	}
}

func TestAuthorizationCodeFlow(t *testing.T) {
	tests := []struct {
		name        string
		clientID    string
		redirectURI string
		extra       url.Values
		exchange    func(*testEnv, string) tokenResponse
	}{
		{
			name:        "headscale_basic_pkce_with_access_type_offline",
			clientID:    "headscale",
			redirectURI: itHeadscaleRedirect,
			extra:       url.Values{"access_type": {"offline"}},
			exchange:    (*testEnv).exchangeHeadscale,
		},
		{
			name:        "headplane_post_pkce",
			clientID:    "headplane",
			redirectURI: itHeadplaneRedirect,
			extra:       nil,
			exchange:    (*testEnv).exchangeHeadplane,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			code, session := e.loginAndGetCode(tt.clientID, tt.redirectURI, tt.extra)

			// Cookie flags and security headers observed on login GET.
			var loginCookie *http.Cookie
			for _, c := range session.loginResp.Cookies() {
				if c.Name == loginCookieName {
					loginCookie = c
				}
			}
			if loginCookie == nil {
				t.Fatal("login cookie not set")
			}
			if !loginCookie.HttpOnly || !loginCookie.Secure || loginCookie.SameSite != http.SameSiteLaxMode {
				t.Errorf("login cookie flags: %+v", loginCookie)
			}
			if loginCookie.Path != "/login" || loginCookie.MaxAge != 600 {
				t.Errorf("login cookie path/max-age: %q %d", loginCookie.Path, loginCookie.MaxAge)
			}
			for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy", "Cache-Control"} {
				if session.loginResp.Header.Get(h) == "" {
					t.Errorf("login response missing header %s", h)
				}
			}
			if cc := session.loginResp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("login Cache-Control = %q, want no-store", cc)
			}

			// Login POST must redirect to callback, callback must redirect with code+state.
			tr := tt.exchange(e, code)
			if tr.status != http.StatusOK {
				t.Fatalf("token status = %d body=%s", tr.status, tr.raw)
			}
			if tr.body["token_type"] != "Bearer" {
				t.Errorf("token_type = %v", tr.body["token_type"])
			}
			if tr.body["access_token"] == "" || tr.body["access_token"] == nil {
				t.Errorf("missing access_token: %v", tr.body)
			}
			idToken, _ := tr.body["id_token"].(string)
			if idToken == "" {
				t.Fatalf("missing id_token: %v", tr.body)
			}
			if rt, ok := tr.body["refresh_token"]; ok && rt != "" {
				t.Errorf("refresh_token issued: %v", rt)
			}
			if expiresIn, ok := tr.body["expires_in"].(float64); !ok || expiresIn <= 0 {
				t.Errorf("expires_in = %v", tr.body["expires_in"])
			}
			if cc := tr.header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("token Cache-Control = %q, want no-store", cc)
			}

			e.verifyIDToken(tt.clientID, idToken, itNonce)

			// UserInfo endpoint.
			accessToken, _ := tr.body["access_token"].(string)
			req, err := http.NewRequest(http.MethodGet, e.server.URL+"/userinfo", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Origin", "https://evil.example")
			uiResp, err := e.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			uiBody := readBody(t, uiResp)
			if uiResp.StatusCode != http.StatusOK {
				t.Fatalf("userinfo status = %d: %s", uiResp.StatusCode, uiBody)
			}
			if uiResp.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("userinfo returned CORS header: %q", uiResp.Header.Get("Access-Control-Allow-Origin"))
			}
			if cc := uiResp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("userinfo Cache-Control = %q, want no-store", cc)
			}
			var ui map[string]any
			if err := json.Unmarshal(uiBody, &ui); err != nil {
				t.Fatalf("decode userinfo: %v", err)
			}
			if ui["sub"] != "tangzhuohao" || ui["email"] != "tangzhuohao@hotmail.com" ||
				ui["email_verified"] != true || ui["preferred_username"] != "tangzhuohao" ||
				ui["name"] != "tangzhuohao" {
				t.Errorf("unexpected userinfo: %v", ui)
			}

			// Unknown access token rejected.
			badReq, _ := http.NewRequest(http.MethodGet, e.server.URL+"/userinfo", nil)
			badReq.Header.Set("Authorization", "Bearer not-a-real-token")
			badResp, err := e.client.Do(badReq)
			if err != nil {
				t.Fatal(err)
			}
			readBody(t, badResp)
			if badResp.StatusCode != http.StatusUnauthorized && badResp.StatusCode != http.StatusForbidden {
				t.Errorf("invalid access token status = %d", badResp.StatusCode)
			}

			// Code replay rejected.
			replay := tt.exchange(e, code)
			if replay.status == http.StatusOK {
				t.Fatalf("code replay succeeded")
			}
			if replay.body["error"] != "invalid_grant" {
				t.Errorf("replay error = %v", replay.body["error"])
			}
		})
	}
}

func TestAuthorizeNegativeCases(t *testing.T) {
	e := newTestEnv(t)
	valid := func() url.Values { return baseAuthorizeParams("headscale", itHeadscaleRedirect) }

	tests := []struct {
		name   string
		mutate func(url.Values)
	}{
		{"response_type token", func(p url.Values) { p.Set("response_type", "token") }},
		{"response_type id_token", func(p url.Values) { p.Set("response_type", "id_token") }},
		{"missing pkce", func(p url.Values) { p.Del("code_challenge"); p.Del("code_challenge_method") }},
		{"plain pkce", func(p url.Values) {
			p.Set("code_challenge", itVerifier)
			p.Set("code_challenge_method", "plain")
		}},
		{"missing pkce method", func(p url.Values) { p.Del("code_challenge_method") }},
		{"http redirect", func(p url.Values) { p.Set("redirect_uri", "http://47.113.226.35:44333/oidc/callback") }},
		{"unregistered redirect", func(p url.Values) { p.Set("redirect_uri", "https://evil.example/cb") }},
		{"subdomain trick redirect", func(p url.Values) {
			p.Set("redirect_uri", "https://47.113.226.35.evil.example:44333/oidc/callback")
		}},
		{"wrong client redirect", func(p url.Values) { p.Set("redirect_uri", itHeadplaneRedirect) }},
		{"trailing slash redirect", func(p url.Values) { p.Set("redirect_uri", itHeadscaleRedirect+"/") }},
		{"missing state", func(p url.Values) { p.Del("state") }},
		{"missing nonce", func(p url.Values) { p.Del("nonce") }},
		{"missing openid scope", func(p url.Values) { p.Set("scope", "profile email") }},
		{"unknown scope", func(p url.Values) { p.Set("scope", "openid phone") }},
		{"custom impersonation scope", func(p url.Values) {
			p.Set("scope", "openid custom_scope:impersonate:tangzhuohao")
		}},
		{"request parameter", func(p url.Values) { p.Set("request", "abc") }},
		{"response_mode fragment", func(p url.Values) { p.Set("response_mode", "fragment") }},
		{"unknown client", func(p url.Values) { p.Set("client_id", "unknown") }},
		{"duplicate client_id", func(p url.Values) { p.Add("client_id", "headplane") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := valid()
			tt.mutate(params)
			resp := e.get("/auth?" + params.Encode())
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", resp.StatusCode, body)
			}
			if loc := resp.Header.Get("Location"); loc != "" {
				t.Fatalf("invalid authorize request redirected to %q", loc)
			}
			var oerr map[string]any
			if err := json.Unmarshal(body, &oerr); err != nil || oerr["error"] == "" {
				t.Fatalf("expected OAuth error JSON, got %s", body)
			}
		})
	}
}

func TestTokenNegativeCases(t *testing.T) {
	e := newTestEnv(t)

	// Unsupported grant types are rejected before anything else.
	for _, grant := range []string{
		"client_credentials",
		"refresh_token",
		"urn:ietf:params:oauth:grant-type:token-exchange",
		"urn:ietf:params:oauth:grant-type:jwt-bearer",
		"urn:ietf:params:oauth:grant-type:device_code",
		"password",
	} {
		t.Run("grant_"+grant, func(t *testing.T) {
			resp := e.postForm("/oauth/token", url.Values{
				"grant_type":    {grant},
				"client_id":     {"headscale"},
				"client_secret": {itHeadscaleSecret},
			})
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", resp.StatusCode, body)
			}
			var out map[string]any
			_ = json.Unmarshal(body, &out)
			if out["error"] != "unsupported_grant_type" {
				t.Errorf("error = %v, want unsupported_grant_type", out["error"])
			}
		})
	}

	// GET token endpoint rejected.
	resp := e.get("/oauth/token")
	readBody(t, resp)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /oauth/token status = %d, want 405", resp.StatusCode)
	}

	// Client authentication method enforcement and bad secrets.
	t.Run("headscale_post_rejected", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headscale", itHeadscaleRedirect, nil)
		tr := e.tokenRequest("headscale", itHeadscaleSecret, itHeadscaleRedirect, code, itVerifier, "post")
		if tr.status != http.StatusUnauthorized || tr.body["error"] != "invalid_client" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})
	t.Run("headplane_basic_rejected", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headplane", itHeadplaneRedirect, nil)
		tr := e.tokenRequest("headplane", itHeadplaneSecret, itHeadplaneRedirect, code, itVerifier, "basic")
		if tr.status != http.StatusUnauthorized || tr.body["error"] != "invalid_client" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})
	t.Run("wrong_secret_basic_rejected", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headscale", itHeadscaleRedirect, nil)
		tr := e.tokenRequest("headscale", "old-shared-secret", itHeadscaleRedirect, code, itVerifier, "basic")
		if tr.status != http.StatusUnauthorized || tr.body["error"] != "invalid_client" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})
	t.Run("wrong_secret_post_rejected", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headplane", itHeadplaneRedirect, nil)
		tr := e.tokenRequest("headplane", "old-shared-secret", itHeadplaneRedirect, code, itVerifier, "post")
		if tr.status != http.StatusUnauthorized || tr.body["error"] != "invalid_client" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})
	t.Run("unknown_client_rejected", func(t *testing.T) {
		tr := e.tokenRequest("unknown", "secret", itHeadscaleRedirect, "code", itVerifier, "basic")
		if tr.status != http.StatusUnauthorized || tr.body["error"] != "invalid_client" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})

	t.Run("missing_verifier_rejected", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headscale", itHeadscaleRedirect, nil)
		tr := e.tokenRequest("headscale", itHeadscaleSecret, itHeadscaleRedirect, code, "", "basic")
		if tr.status != http.StatusBadRequest || tr.body["error"] != "invalid_request" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})
	t.Run("wrong_verifier_rejected_and_code_consumed", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headscale", itHeadscaleRedirect, nil)
		tr := e.tokenRequest("headscale", itHeadscaleSecret, itHeadscaleRedirect, code, "wrong-verifier", "basic")
		if tr.status != http.StatusBadRequest || tr.body["error"] != "invalid_grant" {
			t.Fatalf("wrong verifier: status=%d body=%s", tr.status, tr.raw)
		}
		// Code is consumed after a failed verifier.
		tr = e.exchangeHeadscale(code)
		if tr.status == http.StatusOK {
			t.Fatal("code usable after failed verifier")
		}
	})
	t.Run("redirect_uri_mismatch_rejected", func(t *testing.T) {
		code, _ := e.loginAndGetCode("headscale", itHeadscaleRedirect, nil)
		tr := e.tokenRequest("headscale", itHeadscaleSecret, "https://47.113.226.35:44333/other", code, itVerifier, "basic")
		if tr.status == http.StatusOK || tr.body["error"] != "invalid_grant" {
			t.Fatalf("status=%d body=%s", tr.status, tr.raw)
		}
	})
}

func TestBlockedEndpoints(t *testing.T) {
	e := newTestEnv(t)
	for _, path := range []string{
		"/device_authorization",
		"/device",
		"/device/login",
		"/device/confirm",
		"/oauth/introspect",
		"/revoke",
		"/end_session",
		"/authorize",
		"/logged-out",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req, err := http.NewRequest(method, e.server.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := e.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readBody(t, resp)
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s status = %d, want 404", method, path, resp.StatusCode)
			}
		}
	}
}

func TestLoginSecurity(t *testing.T) {
	t.Run("get_without_id", func(t *testing.T) {
		e := newTestEnv(t)
		resp := e.get("/login/username")
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
		if strings.Contains(string(body), "csrf_token\" value=\"") && !strings.Contains(string(body), `value=""`) {
			t.Logf("body: %s", body)
		}
	})
	t.Run("get_with_bogus_id", func(t *testing.T) {
		e := newTestEnv(t)
		resp := e.get("/login/username?authRequestID=does-not-exist")
		readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
	})
	t.Run("post_without_cookie", func(t *testing.T) {
		e := newTestEnv(t)
		resp := e.postForm("/login/username", url.Values{"csrf_token": {"x"}, "password": {itPassword}})
		readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
	})
	t.Run("bad_csrf_rejected", func(t *testing.T) {
		e := newTestEnv(t)
		session := e.beginLogin("headscale", itHeadscaleRedirect, nil)
		resp := e.submitLogin("wrong-csrf", itPassword)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", resp.StatusCode, body)
		}
		// The original session remains usable because CSRF failure did not consume it.
		loginResp := e.submitLogin(session.csrf, itPassword)
		readBody(t, loginResp)
		if loginResp.StatusCode != http.StatusFound {
			t.Fatalf("valid login after bad CSRF status = %d, want 302", loginResp.StatusCode)
		}
	})
	t.Run("tampered_cookie_rejected", func(t *testing.T) {
		e := newTestEnv(t)
		session := e.beginLogin("headscale", itHeadscaleRedirect, nil)
		cookies := e.client.Jar.Cookies(mustURL(t, e.server.URL+"/login/username"))
		var loginCookie *http.Cookie
		for _, c := range cookies {
			if c.Name == loginCookieName {
				loginCookie = c
			}
		}
		if loginCookie == nil {
			t.Fatal("login cookie missing from jar")
		}
		tampered := *loginCookie
		if strings.HasSuffix(tampered.Value, "A") {
			tampered.Value = tampered.Value[:len(tampered.Value)-1] + "B"
		} else {
			tampered.Value = tampered.Value[:len(tampered.Value)-1] + "A"
		}
		req, err := http.NewRequest(http.MethodPost, e.server.URL+"/login/username", strings.NewReader(url.Values{
			"csrf_token": {session.csrf},
			"password":   {itPassword},
		}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&tampered)
		noJarClient := &http.Client{
			Transport:     e.client.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := noJarClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("tampered cookie status = %d, want 400", resp.StatusCode)
		}
	})
	t.Run("wrong_password_generic_401", func(t *testing.T) {
		e := newTestEnv(t)
		session := e.beginLogin("headplane", itHeadplaneRedirect, nil)
		resp := e.submitLogin(session.csrf, "wrong-password")
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
		if !strings.Contains(string(body), "Invalid credentials.") {
			t.Errorf("generic error message missing: %s", body)
		}
		for _, forbidden := range []string{"bcrypt", "request not found", "invalid or expired login request", session.authRequestID} {
			if strings.Contains(string(body), forbidden) {
				t.Errorf("body leaks internal detail %q", forbidden)
			}
		}
	})
	t.Run("rate_limited_after_five_failures", func(t *testing.T) {
		e := newTestEnv(t)
		session := e.beginLogin("headscale", itHeadscaleRedirect, nil)
		for i := 0; i < 5; i++ {
			resp := e.submitLogin(session.csrf, "wrong-password")
			readBody(t, resp)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("attempt %d status = %d, want 401", i+1, resp.StatusCode)
			}
		}
		resp := e.submitLogin(session.csrf, itPassword)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("6th attempt status = %d, want 429: %s", resp.StatusCode, body)
		}
		if resp.Header.Get("Retry-After") == "" {
			t.Error("429 response missing Retry-After")
		}
		if !strings.Contains(string(body), "Too many failed attempts") {
			t.Errorf("429 body missing generic rate-limit message: %s", body)
		}
	})
}

func TestSecurityHeadersAndHealth(t *testing.T) {
	e := newTestEnv(t)
	for _, path := range []string{"/health", "/.well-known/openid-configuration"} {
		resp := e.get(path)
		readBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d", path, resp.StatusCode)
		}
		for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
			if resp.Header.Get(h) == "" {
				t.Errorf("%s missing header %s", path, h)
			}
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s X-Content-Type-Options = %q", path, resp.Header.Get("X-Content-Type-Options"))
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s X-Frame-Options = %q", path, resp.Header.Get("X-Frame-Options"))
		}
		if resp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s Referrer-Policy = %q", path, resp.Header.Get("Referrer-Policy"))
		}
	}

	resp := e.get("/health")
	body := readBody(t, resp)
	var health map[string]any
	if err := json.Unmarshal(body, &health); err != nil || health["status"] != "healthy" {
		t.Errorf("unexpected health body: %s", body)
	}

	resp = e.get("/login/username?authRequestID=bogus")
	readBody(t, resp)
	csp := resp.Header.Get("Content-Security-Policy")
	for _, origin := range []string{"'self'", "https://47.113.226.35:44333", "https://hdui.tangzhuohao.top"} {
		if !strings.Contains(csp, origin) {
			t.Errorf("CSP form-action missing %q: %s", origin, csp)
		}
	}
	if !strings.Contains(csp, "form-action 'self' https://47.113.226.35:44333 https://hdui.tangzhuohao.top;") {
		t.Errorf("unexpected CSP form-action: %s", csp)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
