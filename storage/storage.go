package storage

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/language"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/Felamande/oidcserver/config"
)

const (
	// AuthRequestTTL is the login-flow authorization request lifetime.
	AuthRequestTTL = 10 * time.Minute
	// AuthCodeTTL is the authorization code lifetime.
	AuthCodeTTL = 60 * time.Second
	// AccessTokenTTL is the opaque access token lifetime.
	AccessTokenTTL = 5 * time.Minute
	// DefaultCleanupInterval is how often expired in-memory state is purged.
	DefaultCleanupInterval = time.Minute
)

var (
	_ op.Storage = (*Storage)(nil)

	errInvalidAuthRequest = errors.New("invalid or expired login request")
	errRequestNotFound    = errors.New("request not found")
	errCodeInvalid        = errors.New("code invalid or expired")
	errTokenInvalid       = errors.New("token is invalid or has expired")
)

type authCode struct {
	requestID string
	expiresAt time.Time
}

// Storage is the in-memory op.Storage implementation supporting only the
// authorization code flow with mandatory PKCE S256.
type Storage struct {
	mu             sync.Mutex
	authRequests   map[string]*AuthRequest
	codes          map[string]authCode
	tokens         map[string]*Token
	clients        map[string]*Client
	userStore      UserStore
	signingKey     *signingKey
	now            func() time.Time
	authRequestTTL time.Duration
	codeTTL        time.Duration
	accessTokenTTL time.Duration
	stop           chan struct{}
	closeOnce      sync.Once
}

type signingKey struct {
	id        string
	algorithm jose.SignatureAlgorithm
	key       *rsa.PrivateKey
}

func (s *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return s.algorithm }

func (s *signingKey) Key() any { return s.key }

func (s *signingKey) ID() string { return s.id }

type publicKey struct {
	signingKey
}

func (s *publicKey) ID() string { return s.id }

func (s *publicKey) Algorithm() jose.SignatureAlgorithm { return s.algorithm }

func (s *publicKey) Use() string { return "sig" }

func (s *publicKey) Key() any { return &s.key.PublicKey }

// NewStorage creates the store, validates inputs, and starts the expiry
// cleanup goroutine. Call Close to stop it.
func NewStorage(userStore UserStore, clients map[string]*Client, signingKeyPEM *rsa.PrivateKey, keyID string) (*Storage, error) {
	if userStore == nil || userStore.ConfiguredUser() == nil {
		return nil, errors.New("user store is not configured")
	}
	if len(clients) == 0 {
		return nil, errors.New("no clients configured")
	}
	if signingKeyPEM == nil {
		return nil, errors.New("signing key is missing")
	}
	if err := signingKeyPEM.Validate(); err != nil {
		return nil, fmt.Errorf("invalid signing key: %w", err)
	}
	if signingKeyPEM.N.BitLen() < config.MinSigningKeyBits {
		return nil, fmt.Errorf("signing key must be at least %d bits", config.MinSigningKeyBits)
	}
	if keyID == "" {
		return nil, errors.New("signing key id is empty")
	}

	clientCopies := make(map[string]*Client, len(clients))
	for id, client := range clients {
		if client == nil {
			return nil, fmt.Errorf("client %q is nil", id)
		}
		clientCopies[id] = client
	}

	s := &Storage{
		authRequests:   make(map[string]*AuthRequest),
		codes:          make(map[string]authCode),
		tokens:         make(map[string]*Token),
		clients:        clientCopies,
		userStore:      userStore,
		now:            time.Now,
		authRequestTTL: AuthRequestTTL,
		codeTTL:        AuthCodeTTL,
		accessTokenTTL: AccessTokenTTL,
		signingKey: &signingKey{
			id:        keyID,
			algorithm: jose.RS256,
			key:       signingKeyPEM,
		},
		stop: make(chan struct{}),
	}
	go s.cleanupLoop(DefaultCleanupInterval)
	return s, nil
}

// Close stops the background cleanup goroutine.
func (s *Storage) Close() {
	s.closeOnce.Do(func() { close(s.stop) })
}

func (s *Storage) cleanupLoop(interval time.Duration) {
	if interval <= 0 {
		interval = DefaultCleanupInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.cleanupExpired()
		case <-s.stop:
			return
		}
	}
}

func (s *Storage) cleanupExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, req := range s.authRequests {
		if req.expired(now) {
			delete(s.authRequests, id)
		}
	}
	for code, entry := range s.codes {
		if !now.Before(entry.expiresAt) {
			delete(s.codes, code)
		}
	}
	for id, token := range s.tokens {
		if !now.Before(token.Expiration) {
			delete(s.tokens, id)
		}
	}
}

// FixedIdentity returns the single configured username and email for the login UI.
func (s *Storage) FixedIdentity() (username, email string) {
	user := s.userStore.ConfiguredUser()
	if user == nil {
		return "", ""
	}
	return user.Username, user.Email
}

// ClientByID returns a configured client by id.
func (s *Storage) ClientByID(clientID string) (*Client, bool) {
	client, ok := s.clients[clientID]
	return client, ok
}

// RedirectOrigins returns the unique scheme://host origins of all configured
// client redirect URIs. The login page CSP uses these so browsers permit the
// post-login form-submission redirect chain to reach client callbacks.
func (s *Storage) RedirectOrigins() []string {
	seen := make(map[string]struct{})
	for _, client := range s.clients {
		for _, raw := range client.redirectURIs {
			u, err := url.Parse(raw)
			if err != nil || u.Scheme == "" || u.Host == "" {
				continue
			}
			seen[u.Scheme+"://"+u.Host] = struct{}{}
		}
	}
	origins := make([]string, 0, len(seen))
	for origin := range seen {
		origins = append(origins, origin)
	}
	sort.Strings(origins)
	return origins
}

// CheckUsernamePassword implements the login authentication step, setting
// the subject, auth_time, and done flag on the authorization request.
func (s *Storage) CheckUsernamePassword(username, password, id string) error {
	s.mu.Lock()
	request, ok := s.authRequests[id]
	if !ok {
		s.mu.Unlock()
		return errInvalidAuthRequest
	}
	if request.expired(s.now()) {
		delete(s.authRequests, id)
		deleteCodesForRequest(s.codes, id)
		s.mu.Unlock()
		return errInvalidAuthRequest
	}
	if request.done {
		s.mu.Unlock()
		return errInvalidAuthRequest
	}
	s.mu.Unlock()

	if !s.userStore.CheckPassword(username, password) {
		return errInvalidCredentials
	}

	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	request, ok = s.authRequests[id]
	if !ok || request.expired(now) || request.done {
		if ok {
			delete(s.authRequests, id)
			deleteCodesForRequest(s.codes, id)
		}
		return errInvalidAuthRequest
	}
	user := s.userStore.GetUserByUsername(username)
	if user == nil {
		return errInvalidCredentials
	}
	request.UserID = user.ID
	request.authTime = now
	request.done = true
	return nil
}

func deleteCodesForRequest(codes map[string]authCode, requestID string) {
	for code, entry := range codes {
		if entry.requestID == requestID {
			delete(codes, code)
		}
	}
}

// CreateAuthRequest validates and stores an authorization request.
func (s *Storage) CreateAuthRequest(ctx context.Context, authReq *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	if authReq == nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("missing authorization request")
	}
	if len(authReq.Prompt) == 1 && authReq.Prompt[0] == oidc.PromptNone {
		return nil, oidc.ErrLoginRequired()
	}
	if authReq.ResponseType != oidc.ResponseTypeCode {
		return nil, oidc.ErrInvalidRequest().WithDescription("only response_type=code is supported")
	}
	if authReq.State == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("state is required")
	}
	if authReq.Nonce == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("nonce is required")
	}
	if authReq.CodeChallenge == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge is required (PKCE S256)")
	}
	if authReq.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
	}
	if !validS256Challenge(authReq.CodeChallenge) {
		return nil, oidc.ErrInvalidRequest().WithDescription("invalid code_challenge")
	}
	if len(authReq.Scopes) == 0 {
		return nil, oidc.ErrInvalidRequest().WithDescription("scope is required")
	}

	client, ok := s.clients[authReq.ClientID]
	if !ok {
		return nil, oidc.ErrInvalidRequest().WithDescription("unknown client")
	}
	if !client.HasRedirectURI(authReq.RedirectURI) {
		return nil, oidc.ErrInvalidRequestRedirectURI().WithDescription("redirect_uri is not registered")
	}
	hasOpenID := false
	seen := make(map[string]struct{}, len(authReq.Scopes))
	for _, scope := range authReq.Scopes {
		if scope == config.ScopeOpenID {
			hasOpenID = true
		}
		if _, exists := seen[scope]; exists {
			return nil, oidc.ErrInvalidRequest().WithDescription("duplicate scope")
		}
		seen[scope] = struct{}{}
		if !client.AllowsScope(scope) {
			return nil, oidc.ErrInvalidRequest().WithDescription("scope not allowed for client")
		}
	}
	if !hasOpenID {
		return nil, oidc.ErrInvalidRequest().WithDescription("openid scope is required")
	}

	now := s.now()
	request := authRequestToInternal(authReq, userID, now, s.authRequestTTL)
	request.ID = uuid.NewString()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.authRequests[request.ID] = request
	return request, nil
}

func validS256Challenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(decoded) == 32
}

// AuthRequestByID returns a live, non-expired authorization request.
func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	request, ok := s.authRequests[id]
	if !ok {
		return nil, errRequestNotFound
	}
	if request.expired(s.now()) {
		delete(s.authRequests, id)
		deleteCodesForRequest(s.codes, id)
		return nil, errRequestNotFound
	}
	return request, nil
}

// AuthRequestByCode consumes an authorization code and returns its request.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.codes[code]
	if !ok {
		return nil, errCodeInvalid
	}
	// Authorization codes are single-use regardless of later validation outcome.
	delete(s.codes, code)
	now := s.now()
	if !now.Before(entry.expiresAt) {
		return nil, errCodeInvalid
	}
	request, ok := s.authRequests[entry.requestID]
	if !ok || request.expired(now) {
		delete(s.authRequests, entry.requestID)
		deleteCodesForRequest(s.codes, entry.requestID)
		return nil, errCodeInvalid
	}
	return request, nil
}

// VerifyCodePKCE checks code_verifier against the PKCE challenge bound to
// code without consuming the code.
func (s *Storage) VerifyCodePKCE(code, verifier string) error {
	if verifier == "" {
		return oidc.ErrInvalidRequest().WithDescription("code_verifier is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.codes[code]
	if !ok {
		return oidc.ErrInvalidGrant().WithDescription("invalid code")
	}
	now := s.now()
	if !now.Before(entry.expiresAt) {
		delete(s.codes, code)
		return oidc.ErrInvalidGrant().WithDescription("expired code")
	}
	request, ok := s.authRequests[entry.requestID]
	if !ok || request.expired(now) {
		return oidc.ErrInvalidGrant().WithDescription("expired authorization request")
	}
	challenge := request.GetCodeChallenge()
	if challenge == nil || challenge.Method != oidc.CodeChallengeMethodS256 || !oidc.VerifyCodeChallenge(challenge, verifier) {
		// A failed verifier invalidates the code to prevent retry/oracle abuse.
		delete(s.codes, code)
		return oidc.ErrInvalidGrant().WithDescription("invalid code_verifier")
	}
	return nil
}

// SaveAuthCode stores a fresh 60-second authorization code for a completed request.
func (s *Storage) SaveAuthCode(ctx context.Context, id string, code string) error {
	if code == "" {
		return errors.New("empty authorization code")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	request, ok := s.authRequests[id]
	if !ok || request.expired(now) || !request.done {
		return errors.New("authorization request not found or not completed")
	}
	s.codes[code] = authCode{requestID: id, expiresAt: now.Add(s.codeTTL)}
	return nil
}

// DeleteAuthRequest removes a completed authorization request and its codes.
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.authRequests, id)
	deleteCodesForRequest(s.codes, id)
	return nil
}

// CreateAccessToken issues an opaque access token bound to subject and client.
func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	authReq, ok := request.(*AuthRequest)
	if !ok || authReq == nil {
		return "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("unsupported token request")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	stored, exists := s.authRequests[authReq.ID]
	if !exists || stored != authReq || !stored.done || stored.expired(now) {
		return "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("authorization request is not valid")
	}
	user := s.userStore.ConfiguredUser()
	if user == nil || stored.UserID != user.ID {
		return "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("subject is not valid")
	}
	if _, ok := s.clients[stored.ApplicationID]; !ok {
		return "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("client is not valid")
	}

	expiration := now.Add(s.accessTokenTTL)
	token := &Token{
		ID:            uuid.NewString(),
		ApplicationID: stored.ApplicationID,
		Subject:       stored.UserID,
		Audience:      append([]string(nil), stored.GetAudience()...),
		Expiration:    expiration,
		Scopes:        append([]string(nil), stored.Scopes...),
	}
	s.tokens[token.ID] = token
	return token.ID, expiration, nil
}

// CreateAccessAndRefreshTokens never issues refresh tokens.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (accessTokenID string, newRefreshToken string, expiration time.Time, err error) {
	return "", "", time.Time{}, oidc.ErrUnsupportedGrantType().WithDescription("refresh tokens are not supported")
}

// TokenRequestByRefreshToken is unsupported.
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	return nil, oidc.ErrUnsupportedGrantType().WithDescription("refresh_token grant is not supported")
}

// TerminateSession removes access tokens for the user/client pair.
func (s *Storage) TerminateSession(ctx context.Context, userID string, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, token := range s.tokens {
		if token.ApplicationID == clientID && token.Subject == userID {
			delete(s.tokens, id)
		}
	}
	return nil
}

// GetRefreshTokenInfo always reports an invalid refresh token.
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (userID string, tokenID string, err error) {
	return "", "", op.ErrInvalidRefreshToken
}

// RevokeToken is unsupported; the revocation endpoint is disabled.
func (s *Storage) RevokeToken(ctx context.Context, tokenIDOrToken string, userID string, clientID string) *oidc.Error {
	return oidc.ErrInvalidRequest().WithDescription("token revocation is not supported")
}

// SigningKey returns the persisted RSA signing key.
func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	return s.signingKey, nil
}

// SignatureAlgorithms returns RS256 only.
func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet returns the public signing key with a stable kid.
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	return []op.Key{&publicKey{*s.signingKey}}, nil
}

// GetClientByClientID returns a configured client.
func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	client, ok := s.clients[clientID]
	if !ok {
		return nil, errors.New("client not found")
	}
	return client, nil
}

// AuthorizeClientIDSecret verifies a client secret against its bcrypt hash.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	client, ok := s.clients[clientID]
	if !ok {
		return errors.New("invalid client credentials")
	}
	if clientSecret == "" {
		return errors.New("invalid client credentials")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(client.secretHash), []byte(clientSecret)); err != nil {
		return errors.New("invalid client credentials")
	}
	return nil
}

// SetUserinfoFromScopes is intentionally empty; SetUserinfoFromRequest is used.
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return nil
}

// SetUserinfoFromRequest populates claims for ID token creation.
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, token op.IDTokenRequest, scopes []string) error {
	return s.setUserinfo(ctx, userinfo, token.GetSubject(), token.GetClientID(), scopes)
}

// SetUserinfoFromToken populates claims for the UserInfo endpoint after
// checking token existence, expiry, and subject.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	s.mu.Lock()
	token, ok := s.tokens[tokenID]
	now := s.now()
	if ok && !now.Before(token.Expiration) {
		delete(s.tokens, tokenID)
		s.mu.Unlock()
		return errors.New("token is invalid or has expired")
	}
	if !ok {
		s.mu.Unlock()
		return errors.New("token is invalid or has expired")
	}
	tokenCopy := *token
	tokenCopy.Scopes = append([]string(nil), token.Scopes...)
	tokenCopy.Audience = append([]string(nil), token.Audience...)
	s.mu.Unlock()

	if tokenCopy.Subject != subject {
		return errors.New("token subject mismatch")
	}
	user := s.userStore.ConfiguredUser()
	if user == nil || tokenCopy.Subject != user.ID {
		return errors.New("token subject is not valid")
	}
	return s.setUserinfo(ctx, userinfo, tokenCopy.Subject, tokenCopy.ApplicationID, tokenCopy.Scopes)
}

// SetIntrospectionFromToken validates token expiry for introspection.
func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	s.mu.Lock()
	token, ok := s.tokens[tokenID]
	now := s.now()
	if ok && !now.Before(token.Expiration) {
		delete(s.tokens, tokenID)
		ok = false
	}
	if !ok {
		s.mu.Unlock()
		return errTokenInvalid
	}
	tokenCopy := *token
	tokenCopy.Scopes = append([]string(nil), token.Scopes...)
	tokenCopy.Audience = append([]string(nil), token.Audience...)
	s.mu.Unlock()

	if tokenCopy.Subject != subject {
		return errTokenInvalid
	}
	authorized := false
	for _, aud := range tokenCopy.Audience {
		if aud == clientID {
			authorized = true
			break
		}
	}
	if !authorized {
		return errors.New("token is not valid for this client")
	}
	userInfo := new(oidc.UserInfo)
	if err := s.setUserinfo(ctx, userInfo, subject, clientID, tokenCopy.Scopes); err != nil {
		return err
	}
	introspection.SetUserInfo(userInfo)
	introspection.Scope = tokenCopy.Scopes
	introspection.ClientID = tokenCopy.ApplicationID
	return nil
}

// GetPrivateClaimsFromScopes returns no custom claims.
func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	return nil, nil
}

// GetKeyByIDAndClientID explicitly rejects JWT profile authentication.
func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, errors.New("JWT profile is not supported")
}

// ValidateJWTProfileScopes explicitly rejects JWT profile grants.
func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	return nil, errors.New("JWT profile is not supported")
}

// Health reports store readiness.
func (s *Storage) Health(ctx context.Context) error {
	if s.userStore == nil || s.userStore.ConfiguredUser() == nil {
		return errors.New("user store is not configured")
	}
	if len(s.clients) == 0 {
		return errors.New("no clients configured")
	}
	if s.signingKey == nil || s.signingKey.key == nil {
		return errors.New("signing key is not configured")
	}
	return nil
}

func (s *Storage) setUserinfo(ctx context.Context, userInfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	user := s.userStore.GetUserByID(userID)
	if user == nil {
		return errors.New("user not found")
	}
	for _, scope := range scopes {
		switch scope {
		case oidc.ScopeOpenID:
			userInfo.Subject = user.ID
		case oidc.ScopeEmail:
			userInfo.Email = user.Email
			userInfo.EmailVerified = oidc.Bool(user.EmailVerified)
		case oidc.ScopeProfile:
			userInfo.PreferredUsername = user.Username
			userInfo.Name = user.Name
			userInfo.GivenName = user.GivenName
			userInfo.FamilyName = user.FamilyName
			if user.Locale != "" {
				if tag, err := language.Parse(user.Locale); err == nil {
					userInfo.Locale = oidc.NewLocale(tag)
				}
			}
			if len(user.Groups) > 0 {
				userInfo.AppendClaims("groups", append([]string(nil), user.Groups...))
			}
		}
	}
	return nil
}

// AuthRequestDone marks a request completed; intended for tests.
func (s *Storage) AuthRequestDone(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	request, ok := s.authRequests[id]
	if !ok {
		return errRequestNotFound
	}
	request.done = true
	return nil
}
