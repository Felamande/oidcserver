package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	loginCookieName   = "oidc_login"
	loginCookiePath   = "/login"
	loginCookieMaxAge = 600

	loginMaxAttempts   = 5
	loginAttemptWindow = time.Minute
	loginBaseLockout   = time.Minute
	loginMaxLockout    = 15 * time.Minute
)

type authenticate interface {
	CheckUsernamePassword(username, password, id string) error
	FixedIdentity() (username, email string)
}

type login struct {
	store     Storage
	router    chi.Router
	callback  func(context.Context, string) string
	cookieKey []byte
	logger    *slog.Logger
	limiter   *rateLimiter
	now       func() time.Time
}

// NewLogin creates the fixed-user login UI handlers.
func NewLogin(store Storage, callback func(context.Context, string) string, issuerInterceptor *op.IssuerInterceptor, cookieKey []byte, logger *slog.Logger) *login {
	if logger == nil {
		logger = slog.Default()
	}
	l := &login{
		store:     store,
		callback:  callback,
		cookieKey: append([]byte(nil), cookieKey...),
		logger:    logger,
		now:       time.Now,
	}
	l.limiter = newRateLimiter(loginMaxAttempts, loginAttemptWindow, loginBaseLockout, loginMaxLockout, l.now)
	l.createRouter(issuerInterceptor)
	return l
}

func (l *login) createRouter(issuerInterceptor *op.IssuerInterceptor) {
	l.router = chi.NewRouter()
	l.router.Get("/username", l.loginHandler)
	l.router.Post("/username", issuerInterceptor.HandlerFunc(l.checkLoginHandler))
}

type loginPageData struct {
	Username string
	Email    string
	CSRF     string
	Error    string
}

func (l *login) renderLogin(w http.ResponseWriter, status int, data loginPageData) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, "login", data); err != nil {
		l.logger.Error("render login template", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

type loginCookiePayload struct {
	AuthRequestID string `json:"arid"`
	CSRF          string `json:"csrf"`
	ExpiresAt     int64  `json:"exp"`
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func signLoginCookie(payload loginCookiePayload, key []byte) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(encodedPayload))
	encodedMAC := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encodedPayload + "." + encodedMAC, nil
}

func verifyLoginCookie(value string, key []byte, now time.Time) (*loginCookiePayload, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("malformed login cookie")
	}
	providedMAC, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed login cookie signature")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(parts[0]))
	expectedMAC := mac.Sum(nil)
	if !hmac.Equal(providedMAC, expectedMAC) {
		return nil, errors.New("invalid login cookie signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed login cookie payload")
	}
	var payload loginCookiePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("malformed login cookie payload")
	}
	if payload.AuthRequestID == "" || payload.CSRF == "" {
		return nil, errors.New("incomplete login cookie")
	}
	if payload.ExpiresAt <= now.Unix() {
		return nil, errors.New("expired login cookie")
	}
	return &payload, nil
}

func (l *login) setLoginCookie(w http.ResponseWriter, payload loginCookiePayload) error {
	value, err := signLoginCookie(payload, l.cookieKey)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    value,
		Path:     loginCookiePath,
		MaxAge:   loginCookieMaxAge,
		Expires:  l.now().Add(loginCookieMaxAge * time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (l *login) clearLoginCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    "",
		Path:     loginCookiePath,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (l *login) loginHandler(w http.ResponseWriter, r *http.Request) {
	username, email := l.store.FixedIdentity()
	id := r.URL.Query().Get(queryAuthRequestID)
	if id == "" {
		l.renderLogin(w, http.StatusBadRequest, loginPageData{
			Username: username,
			Email:    email,
			Error:    "This login link is invalid or has expired.",
		})
		return
	}
	authReq, err := l.store.AuthRequestByID(r.Context(), id)
	if err != nil || authReq.Done() {
		l.renderLogin(w, http.StatusBadRequest, loginPageData{
			Username: username,
			Email:    email,
			Error:    "This login link is invalid or has expired.",
		})
		return
	}
	csrf, err := randomToken()
	if err != nil {
		l.logger.Error("generate login CSRF token", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	payload := loginCookiePayload{
		AuthRequestID: id,
		CSRF:          csrf,
		ExpiresAt:     l.now().Add(loginCookieMaxAge * time.Second).Unix(),
	}
	if err := l.setLoginCookie(w, payload); err != nil {
		l.logger.Error("set login cookie", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	l.renderLogin(w, http.StatusOK, loginPageData{
		Username: username,
		Email:    email,
		CSRF:     csrf,
	})
}

func (l *login) checkLoginHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		l.renderLogin(w, http.StatusBadRequest, loginPageData{Error: "Invalid login request."})
		return
	}

	username, email := l.store.FixedIdentity()
	clientKey := clientIP(r)
	if allowed, retryAfter := l.limiter.Allow(clientKey); !allowed {
		seconds := int(retryAfter.Seconds())
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", itoa(seconds))
		l.renderLogin(w, http.StatusTooManyRequests, loginPageData{
			Username: username,
			Email:    email,
			Error:    "Too many failed attempts. Try again later.",
		})
		return
	}

	genericFailure := func(status int, message string) {
		l.renderLogin(w, status, loginPageData{
			Username: username,
			Email:    email,
			Error:    message,
		})
	}

	cookie, err := r.Cookie(loginCookieName)
	if err != nil {
		genericFailure(http.StatusBadRequest, "Your login session is invalid or has expired. Please start again.")
		return
	}
	payload, err := verifyLoginCookie(cookie.Value, l.cookieKey, l.now())
	if err != nil {
		genericFailure(http.StatusBadRequest, "Your login session is invalid or has expired. Please start again.")
		return
	}

	csrf := r.PostForm.Get("csrf_token")
	if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(payload.CSRF)) != 1 {
		genericFailure(http.StatusBadRequest, "Your login session is invalid or has expired. Please start again.")
		return
	}

	authReq, err := l.store.AuthRequestByID(r.Context(), payload.AuthRequestID)
	if err != nil || authReq.Done() {
		genericFailure(http.StatusBadRequest, "Your login session is invalid or has expired. Please start again.")
		return
	}

	password := r.PostForm.Get("password")
	if password == "" {
		l.limiter.RecordFailure(clientKey)
		genericFailure(http.StatusUnauthorized, "Invalid credentials.")
		return
	}
	if err := l.store.CheckUsernamePassword(username, password, payload.AuthRequestID); err != nil {
		l.limiter.RecordFailure(clientKey)
		genericFailure(http.StatusUnauthorized, "Invalid credentials.")
		return
	}

	l.limiter.Reset(clientKey)
	l.clearLoginCookie(w)
	http.Redirect(w, r, l.callback(r.Context(), payload.AuthRequestID), http.StatusFound)
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// clientIP derives a stable rate-limit key. X-Forwarded-For is only trusted
// when the immediate peer is on a private or loopback address (the Caddy
// reverse proxy on the Docker network).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if parsed := net.ParseIP(first); parsed != nil {
				return parsed.String()
			}
		}
	}
	return host
}

type rateLimitEntry struct {
	failures     int
	windowStart  time.Time
	strikes      int
	blockedUntil time.Time
}

type rateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	baseLockout time.Duration
	maxLockout  time.Duration
	now         func() time.Time
	entries     map[string]*rateLimitEntry
}

func newRateLimiter(maxAttempts int, window, baseLockout, maxLockout time.Duration, now func() time.Time) *rateLimiter {
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		baseLockout: baseLockout,
		maxLockout:  maxLockout,
		now:         now,
		entries:     make(map[string]*rateLimitEntry),
	}
}

func (l *rateLimiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry, ok := l.entries[key]
	if !ok {
		return true, 0
	}
	if now.Before(entry.blockedUntil) {
		return false, entry.blockedUntil.Sub(now)
	}
	if !entry.windowStart.IsZero() && now.Sub(entry.windowStart) >= l.window {
		entry.failures = 0
		entry.windowStart = time.Time{}
	}
	if len(l.entries) > 1024 {
		for k, e := range l.entries {
			if now.After(e.blockedUntil) && (e.windowStart.IsZero() || now.Sub(e.windowStart) >= l.window) {
				delete(l.entries, k)
			}
		}
	}
	return true, 0
}

func (l *rateLimiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry, ok := l.entries[key]
	if !ok {
		entry = &rateLimitEntry{}
		l.entries[key] = entry
	}
	if entry.windowStart.IsZero() || now.Sub(entry.windowStart) >= l.window {
		entry.windowStart = now
		entry.failures = 0
	}
	entry.failures++
	if entry.failures >= l.maxAttempts {
		entry.strikes++
		lockout := l.baseLockout
		for i := 1; i < entry.strikes && lockout < l.maxLockout; i++ {
			lockout *= 2
		}
		if lockout > l.maxLockout {
			lockout = l.maxLockout
		}
		entry.blockedUntil = now.Add(lockout)
		entry.failures = 0
		entry.windowStart = time.Time{}
	}
}

func (l *rateLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}
