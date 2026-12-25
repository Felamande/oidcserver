package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/zitadel/logging"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"
)

const (
	supportedScopeOpenID  = "openid"
	supportedScopeProfile = "profile"
	supportedScopeEmail   = "email"
)

// Storage is the minimal storage surface required by the server.
type Storage interface {
	op.Storage
	authenticate
	VerifyCodePKCE(code, verifier string) error
	RedirectOrigins() []string
}

type configuredClient interface {
	op.Client
	AllowsScope(string) bool
	HasRedirectURI(string) bool
	AuthMethodName() string
}

// simple counter for request IDs
var counter atomic.Int64

// SetupServer creates a minimal OIDC server that only supports the
// authorization code flow with mandatory PKCE S256.
func SetupServer(issuer string, cryptoKey [32]byte, cookieKey []byte, store Storage, logger *slog.Logger, extraOptions ...op.Option) (chi.Router, error) {
	if store == nil {
		return nil, errors.New("storage is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if len(cookieKey) != 32 {
		return nil, errors.New("cookie key must be 32 bytes")
	}

	provider, err := newOP(store, issuer, cryptoKey, logger, extraOptions...)
	if err != nil {
		return nil, err
	}

	router := chi.NewRouter()
	router.Use(logging.Middleware(
		logging.WithLogger(logger),
		logging.WithIDFunc(func() slog.Attr {
			return slog.Int64("id", counter.Add(1))
		}),
	))
	formActionSources := "'self'"
	for _, origin := range store.RedirectOrigins() {
		formActionSources += " " + origin
	}
	router.Use(securityHeadersMiddleware(formActionSources))
	router.Use(noStoreMiddleware)
	router.Use(blockedEndpointsMiddleware)
	router.Use(validationMiddleware(store))

	router.Get("/health", healthHandler(store))
	router.Get("/.well-known/openid-configuration", discoveryHandler(issuer))

	l := NewLogin(store, op.AuthCallbackURL(provider), op.NewIssuerInterceptor(provider.IssuerFromRequest), cookieKey, logger)
	router.Mount("/login/", http.StripPrefix("/login", l.router))
	router.Mount("/", provider)

	return router, nil
}

func healthHandler(store Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		body := map[string]string{
			"status":    "healthy",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
		if err := store.Health(r.Context()); err != nil {
			status = http.StatusServiceUnavailable
			body["status"] = "unhealthy"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
}

type discoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JwksURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	RequestParameterSupported         bool     `json:"request_parameter_supported"`
}

func discoveryHandler(issuer string) http.HandlerFunc {
	issuer = strings.TrimSuffix(issuer, "/")
	doc := discoveryDocument{
		Issuer:                issuer,
		AuthorizationEndpoint: issuer + "/auth",
		TokenEndpoint:         issuer + "/oauth/token",
		UserinfoEndpoint:      issuer + "/userinfo",
		JwksURI:               issuer + "/keys",
		ResponseTypesSupported: []string{
			string(oidc.ResponseTypeCode),
		},
		GrantTypesSupported: []string{
			string(oidc.GrantTypeCode),
		},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
		ScopesSupported: []string{
			supportedScopeOpenID,
			supportedScopeProfile,
			supportedScopeEmail,
		},
		TokenEndpointAuthMethodsSupported: []string{
			string(oidc.AuthMethodBasic),
			string(oidc.AuthMethodPost),
		},
		ClaimsSupported: []string{
			"iss", "aud", "sub", "exp", "iat", "auth_time", "nonce", "amr",
			"email", "email_verified", "preferred_username", "name",
			"given_name", "family_name", "locale", "groups",
		},
		CodeChallengeMethodsSupported: []string{
			string(oidc.CodeChallengeMethodS256),
		},
		RequestParameterSupported: false,
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(doc)
	}
}

func securityHeadersMiddleware(formActionSources string) func(http.Handler) http.Handler {
	csp := "default-src 'none'; style-src 'unsafe-inline'; form-action " + formActionSources + "; frame-ancestors 'none'; base-uri 'none'"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Content-Security-Policy", csp)
			h.Set("Referrer-Policy", "no-referrer")
			next.ServeHTTP(w, r)
		})
	}
}

func noStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/login" || strings.HasPrefix(p, "/login/") ||
			p == "/auth" || strings.HasPrefix(p, "/auth/") ||
			p == "/oauth/token" || p == "/userinfo" ||
			p == "/callback" || strings.HasPrefix(p, "/callback/") ||
			p == "/logged-out" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func blockedEndpointsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean(r.URL.Path)
		switch {
		case p == "/device_authorization",
			p == "/device",
			strings.HasPrefix(p, "/device/"),
			p == "/oauth/introspect",
			p == "/revoke",
			p == "/end_session",
			p == "/authorize",
			p == "/logged-out":
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type oauthError struct {
	status      int
	code        string
	description string
}

func (e *oauthError) Error() string { return e.description }

func writeOAuthError(w http.ResponseWriter, err *oauthError) {
	if err.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="oidc"`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(err.status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             err.code,
		"error_description": err.description,
	})
}

func invalidRequest(description string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, code: "invalid_request", description: description}
}

func invalidClient(description string) *oauthError {
	return &oauthError{status: http.StatusUnauthorized, code: "invalid_client", description: description}
}

func validationMiddleware(store Storage) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth":
				if err := validateAuthorizeRequest(r, store); err != nil {
					writeOAuthError(w, err)
					return
				}
			case "/oauth/token":
				if r.Method != http.MethodPost {
					w.Header().Set("Allow", http.MethodPost)
					writeOAuthError(w, &oauthError{
						status:      http.StatusMethodNotAllowed,
						code:        "invalid_request",
						description: "token endpoint requires POST",
					})
					return
				}
				if err := validateTokenRequest(r, store); err != nil {
					writeOAuthError(w, err)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func singleFormValue(values url.Values, name string) (string, error) {
	vals, ok := values[name]
	if !ok || len(vals) != 1 {
		return "", fmt.Errorf("parameter %s must be provided exactly once", name)
	}
	return vals[0], nil
}

func singlePostValue(r *http.Request, name string) (string, error) {
	return singleFormValue(r.PostForm, name)
}

func lookupConfiguredClient(ctx context.Context, store Storage, clientID string) (configuredClient, error) {
	client, err := store.GetClientByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	cc, ok := client.(configuredClient)
	if !ok {
		return nil, errors.New("unsupported client type")
	}
	return cc, nil
}

func validPKCEChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(decoded) == 32
}

func validateAuthorizeRequest(r *http.Request, store Storage) *oauthError {
	if err := r.ParseForm(); err != nil {
		return invalidRequest("cannot parse authorization request")
	}
	for _, forbidden := range []string{"request", "request_uri"} {
		if _, ok := r.Form[forbidden]; ok {
			return invalidRequest(forbidden + " parameter is not supported")
		}
	}

	clientID, err := singleFormValue(r.Form, "client_id")
	if err != nil || clientID == "" {
		return invalidRequest("client_id is required")
	}
	client, err := lookupConfiguredClient(r.Context(), store, clientID)
	if err != nil {
		return invalidRequest("unknown client")
	}

	redirectURI, err := singleFormValue(r.Form, "redirect_uri")
	if err != nil || redirectURI == "" {
		return invalidRequest("redirect_uri is required")
	}
	if !client.HasRedirectURI(redirectURI) {
		return invalidRequest("redirect_uri is not registered for this client")
	}

	responseType, err := singleFormValue(r.Form, "response_type")
	if err != nil || responseType != string(oidc.ResponseTypeCode) {
		return &oauthError{
			status:      http.StatusBadRequest,
			code:        "unsupported_response_type",
			description: "only response_type=code is supported",
		}
	}

	state, err := singleFormValue(r.Form, "state")
	if err != nil || state == "" {
		return invalidRequest("state is required")
	}
	nonce, err := singleFormValue(r.Form, "nonce")
	if err != nil || nonce == "" {
		return invalidRequest("nonce is required")
	}

	challenge, err := singleFormValue(r.Form, "code_challenge")
	if err != nil || !validPKCEChallenge(challenge) {
		return invalidRequest("code_challenge is required (PKCE S256)")
	}
	method, err := singleFormValue(r.Form, "code_challenge_method")
	if err != nil || method != string(oidc.CodeChallengeMethodS256) {
		return invalidRequest("code_challenge_method must be S256")
	}

	scopeValue, err := singleFormValue(r.Form, "scope")
	if err != nil {
		return invalidRequest("scope is required")
	}
	scopes := strings.Fields(scopeValue)
	if len(scopes) == 0 {
		return invalidRequest("scope is required")
	}
	hasOpenID := false
	seen := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		switch scope {
		case supportedScopeOpenID, supportedScopeProfile, supportedScopeEmail:
		default:
			return invalidRequest("unsupported scope")
		}
		if _, exists := seen[scope]; exists {
			return invalidRequest("duplicate scope")
		}
		seen[scope] = struct{}{}
		if scope == supportedScopeOpenID {
			hasOpenID = true
		}
		if !client.AllowsScope(scope) {
			return invalidRequest("scope is not allowed for this client")
		}
	}
	if !hasOpenID {
		return invalidRequest("openid scope is required")
	}

	if vals, ok := r.Form["response_mode"]; ok {
		if len(vals) != 1 || (vals[0] != "" && vals[0] != string(oidc.ResponseModeQuery)) {
			return invalidRequest("only response_mode=query is supported")
		}
	}

	// Extra parameters such as access_type=offline are intentionally ignored.
	return nil
}

func validateTokenRequest(r *http.Request, store Storage) *oauthError {
	if err := r.ParseForm(); err != nil {
		return invalidRequest("cannot parse token request")
	}

	authHeader := r.Header.Get("Authorization")
	hasAuthHeader := authHeader != ""
	var basicUser, basicPass string
	usingBasic := false
	if hasAuthHeader {
		user, pass, ok := r.BasicAuth()
		if !ok {
			return invalidClient("invalid client authentication")
		}
		// Mirror the OIDC library and golang.org/x/oauth2: Basic credentials
		// are form-urlencoded before base64 encoding.
		user, err := url.QueryUnescape(user)
		if err != nil {
			return invalidClient("invalid client authentication")
		}
		pass, err = url.QueryUnescape(pass)
		if err != nil {
			return invalidClient("invalid client authentication")
		}
		basicUser, basicPass = user, pass
		usingBasic = true
	}

	if len(r.PostForm["client_id"]) > 1 || len(r.PostForm["client_secret"]) > 1 || len(r.PostForm["grant_type"]) > 1 {
		return invalidRequest("duplicate token request parameter")
	}
	if r.URL.Query().Has("client_secret") {
		return invalidRequest("client credentials must not be sent in the query")
	}
	if _, ok := r.PostForm["client_assertion"]; ok {
		return invalidClient("client_assertion is not supported")
	}
	if _, ok := r.PostForm["client_assertion_type"]; ok {
		return invalidClient("client_assertion_type is not supported")
	}

	grantType := r.PostForm.Get("grant_type")
	if grantType == "" {
		return invalidRequest("grant_type is required")
	}
	if grantType != string(oidc.GrantTypeCode) {
		return &oauthError{
			status:      http.StatusBadRequest,
			code:        "unsupported_grant_type",
			description: "only grant_type=authorization_code is supported",
		}
	}

	formClientID := r.PostForm.Get("client_id")
	formClientSecret := r.PostForm.Get("client_secret")

	var clientID, clientSecret string
	if usingBasic {
		clientID = basicUser
		clientSecret = basicPass
		if formClientSecret != "" {
			return invalidRequest("multiple client authentication methods are not allowed")
		}
		if formClientID != "" && formClientID != clientID {
			return invalidRequest("client_id does not match Authorization header")
		}
	} else {
		clientID = formClientID
		clientSecret = formClientSecret
	}
	if clientID == "" || clientSecret == "" {
		return invalidClient("client authentication is required")
	}

	client, err := lookupConfiguredClient(r.Context(), store, clientID)
	if err != nil {
		return invalidClient("invalid client credentials")
	}
	switch client.AuthMethod() {
	case oidc.AuthMethodBasic:
		if !usingBasic {
			return invalidClient("client requires client_secret_basic")
		}
	case oidc.AuthMethodPost:
		if hasAuthHeader {
			return invalidClient("client requires client_secret_post")
		}
	default:
		return invalidClient("unsupported client authentication method")
	}

	if err := store.AuthorizeClientIDSecret(r.Context(), clientID, clientSecret); err != nil {
		return invalidClient("invalid client credentials")
	}

	code, err := singlePostValue(r, "code")
	if err != nil || code == "" {
		return invalidRequest("code is required")
	}
	verifier, err := singlePostValue(r, "code_verifier")
	if err != nil || verifier == "" {
		return invalidRequest("code_verifier is required")
	}
	redirectURI, err := singlePostValue(r, "redirect_uri")
	if err != nil || redirectURI == "" {
		return invalidRequest("redirect_uri is required")
	}
	if err := store.VerifyCodePKCE(code, verifier); err != nil {
		return &oauthError{
			status:      http.StatusBadRequest,
			code:        "invalid_grant",
			description: "invalid code or code_verifier",
		}
	}
	return nil
}

// newOP creates the OpenID Provider with only the minimal features enabled.
func newOP(storage op.Storage, issuer string, key [32]byte, logger *slog.Logger, extraOptions ...op.Option) (op.OpenIDProvider, error) {
	config := &op.Config{
		CryptoKey: key,

		// will be used if the end_session endpoint is called without a post_logout_redirect_uri
		DefaultLogoutRedirectURI: "",

		// enables code_challenge_method S256 for PKCE (and therefore PKCE in general)
		CodeMethodS256: true,

		// enables additional client_id/client_secret authentication by form post (not only HTTP Basic Auth)
		AuthMethodPost: true,

		AuthMethodPrivateKeyJWT: false,
		GrantTypeRefreshToken:   false,
		RequestObjectSupported:  false,

		SupportedUILocales: []language.Tag{language.English},
		SupportedScopes: []string{
			supportedScopeOpenID,
			supportedScopeProfile,
			supportedScopeEmail,
		},
		SupportedClaims: []string{
			"iss", "aud", "sub", "exp", "iat", "auth_time", "nonce", "amr",
			"email", "email_verified", "preferred_username", "name",
			"given_name", "family_name", "locale", "groups",
		},
	}
	handler, err := op.NewOpenIDProvider(issuer, config, storage,
		append([]op.Option{
			// as an example on how to customize an endpoint this will change the authorization_endpoint from /authorize to /auth
			op.WithCustomAuthEndpoint(op.NewEndpoint("auth")),
			// No CORS middleware; none of the endpoints require cross-origin access.
			op.WithCORSOptions(nil),
			// Pass our logger to the OP
			op.WithLogger(logger.WithGroup("op")),
		}, extraOptions...)...,
	)
	if err != nil {
		return nil, err
	}
	return handler, nil
}
