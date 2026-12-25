package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

const (
	// DefaultPort is used when PORT is not set.
	DefaultPort = "80"

	// AuthMethodBasic is HTTP Basic client authentication (client_secret_basic).
	AuthMethodBasic = "client_secret_basic"
	// AuthMethodPost is form post client authentication (client_secret_post).
	AuthMethodPost = "client_secret_post"

	// ScopeOpenID, ScopeProfile, ScopeEmail are the only supported scopes.
	ScopeOpenID  = "openid"
	ScopeProfile = "profile"
	ScopeEmail   = "email"

	// MinBcryptCost is the minimum accepted bcrypt cost for configured hashes.
	MinBcryptCost = 10
)

var supportedScopes = map[string]struct{}{
	ScopeOpenID:  {},
	ScopeProfile: {},
	ScopeEmail:   {},
}

// UserConfig is the single fixed OIDC user.
type UserConfig struct {
	Sub           string   `json:"sub"`
	Username      string   `json:"username"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Name          string   `json:"name"`
	GivenName     string   `json:"given_name,omitempty"`
	FamilyName    string   `json:"family_name,omitempty"`
	Locale        string   `json:"locale,omitempty"`
	Groups        []string `json:"groups,omitempty"`
	PasswordHash  string   `json:"password_hash"`
}

// ClientConfig is a single confidential OIDC client.
type ClientConfig struct {
	ID           string   `json:"id"`
	SecretHash   string   `json:"secret_hash"`
	RedirectURIs []string `json:"redirect_uris"`
	AuthMethod   string   `json:"auth_method"`
	Scopes       []string `json:"scopes"`
}

// Config holds runtime environment settings plus the validated on-disk config.
type Config struct {
	// Runtime settings (from environment variables).
	Issuer         string `json:"-"`
	Port           string `json:"-"`
	ConfigFile     string `json:"-"`
	SigningKeyFile string `json:"-"`
	TokenKeyFile   string `json:"-"`
	CookieKeyFile  string `json:"-"`

	// On-disk settings (config.json).
	User                   *UserConfig    `json:"user"`
	Clients                []ClientConfig `json:"clients"`
	PostLogoutRedirectURIs []string       `json:"post_logout_redirect_uris"`
}

// ListenAddr returns the address the HTTP server should listen on.
func (c *Config) ListenAddr() string {
	return ":" + c.Port
}

// LoadFromEnv loads runtime settings from environment variables and the
// on-disk configuration file referenced by CONFIG_FILE.
func LoadFromEnv() (*Config, error) {
	issuer := os.Getenv("ISSUER")
	if issuer == "" {
		return nil, errors.New("ISSUER is required")
	}
	if err := ValidateIssuer(issuer); err != nil {
		return nil, fmt.Errorf("ISSUER: %w", err)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = DefaultPort
	}
	if err := ValidatePort(port); err != nil {
		return nil, fmt.Errorf("PORT: %w", err)
	}

	for _, legacy := range []string{"USERS_FILE", "REDIRECT_URI", "CLIENT_ID", "CLIENT_SECRET"} {
		if _, ok := os.LookupEnv(legacy); ok {
			return nil, fmt.Errorf("legacy environment variable %s is not supported", legacy)
		}
	}

	configFile := os.Getenv("CONFIG_FILE")
	if configFile == "" {
		return nil, errors.New("CONFIG_FILE is required")
	}
	signingKeyFile := os.Getenv("SIGNING_KEY_FILE")
	if signingKeyFile == "" {
		return nil, errors.New("SIGNING_KEY_FILE is required")
	}
	tokenKeyFile := os.Getenv("TOKEN_KEY_FILE")
	if tokenKeyFile == "" {
		return nil, errors.New("TOKEN_KEY_FILE is required")
	}
	cookieKeyFile := os.Getenv("COOKIE_KEY_FILE")
	if cookieKeyFile == "" {
		return nil, errors.New("COOKIE_KEY_FILE is required")
	}

	cfg, err := LoadFile(configFile)
	if err != nil {
		return nil, err
	}
	cfg.Issuer = issuer
	cfg.Port = port
	cfg.ConfigFile = configFile
	cfg.SigningKeyFile = signingKeyFile
	cfg.TokenKeyFile = tokenKeyFile
	cfg.CookieKeyFile = cookieKeyFile
	return cfg, nil
}

// LoadFile reads and validates a config.json file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates config.json bytes.
func Parse(data []byte) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("config is empty")
	}
	if err := rejectDuplicateTopLevelKeys(data); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

// rejectDuplicateTopLevelKeys catches duplicate "user" (or other top-level)
// keys so that multiple user definitions cannot silently overwrite each other.
func rejectDuplicateTopLevelKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("decode config: top-level JSON value must be an object")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode config: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("decode config: invalid object key")
		}
		if _, exists := seen[key]; exists {
			if key == "user" {
				return errors.New("config must contain exactly one user: duplicate \"user\" key")
			}
			return fmt.Errorf("decode config: duplicate top-level key %q", key)
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("decode config: %w", err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	return nil
}

// Validate checks every field of the file-based configuration.
func (c *Config) Validate() error {
	if c.User == nil {
		return errors.New("config must contain exactly one user: user is missing")
	}
	if err := c.User.Validate(); err != nil {
		return fmt.Errorf("user: %w", err)
	}
	if len(c.Clients) == 0 {
		return errors.New("at least one client is required")
	}

	clientIDs := make(map[string]struct{}, len(c.Clients))
	for i := range c.Clients {
		client := &c.Clients[i]
		if err := client.Validate(); err != nil {
			return fmt.Errorf("clients[%d]: %w", i, err)
		}
		if _, exists := clientIDs[client.ID]; exists {
			return fmt.Errorf("clients[%d]: duplicate client id %q", i, client.ID)
		}
		clientIDs[client.ID] = struct{}{}
	}

	seenPostLogout := make(map[string]struct{}, len(c.PostLogoutRedirectURIs))
	for i, uri := range c.PostLogoutRedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return fmt.Errorf("post_logout_redirect_uris[%d]: %w", i, err)
		}
		if _, exists := seenPostLogout[uri]; exists {
			return fmt.Errorf("post_logout_redirect_uris[%d]: duplicate URI %q", i, uri)
		}
		seenPostLogout[uri] = struct{}{}
	}
	return nil
}

// Validate checks the single fixed user.
func (u *UserConfig) Validate() error {
	if strings.TrimSpace(u.Sub) == "" {
		return errors.New("sub is required")
	}
	if u.Sub != strings.TrimSpace(u.Sub) || hasWhitespaceOrControl(u.Sub) {
		return errors.New("sub must not contain whitespace or control characters")
	}
	if u.Username == "" {
		return errors.New("username is required")
	}
	if err := ValidateUsername(u.Username); err != nil {
		return fmt.Errorf("username: %w", err)
	}
	if u.Email == "" {
		return errors.New("email is required")
	}
	addr, err := mail.ParseAddress(u.Email)
	if err != nil || addr.Address != u.Email || addr.Name != "" {
		return fmt.Errorf("email %q is not a valid bare email address", u.Email)
	}
	if !u.EmailVerified {
		return errors.New("email_verified must be true")
	}
	if u.Name == "" {
		return errors.New("name is required")
	}
	if u.Name != strings.TrimSpace(u.Name) || hasWhitespaceOrControl(u.Name) {
		return errors.New("name must not be empty, padded, or contain control characters")
	}
	if err := ValidateBcryptHash(u.PasswordHash); err != nil {
		return fmt.Errorf("password_hash: %w", err)
	}
	seenGroups := make(map[string]struct{}, len(u.Groups))
	for i, group := range u.Groups {
		if strings.TrimSpace(group) == "" {
			return fmt.Errorf("groups[%d]: must not be empty", i)
		}
		if _, exists := seenGroups[group]; exists {
			return fmt.Errorf("groups[%d]: duplicate group %q", i, group)
		}
		seenGroups[group] = struct{}{}
	}
	return nil
}

// Validate checks a single client.
func (c *ClientConfig) Validate() error {
	if c.ID == "" || strings.TrimSpace(c.ID) != c.ID || hasWhitespaceOrControl(c.ID) {
		return errors.New("id is required and must not contain whitespace")
	}
	if err := ValidateBcryptHash(c.SecretHash); err != nil {
		return fmt.Errorf("secret_hash: %w", err)
	}
	if len(c.RedirectURIs) == 0 {
		return errors.New("redirect_uris must contain at least one URI")
	}
	seen := make(map[string]struct{}, len(c.RedirectURIs))
	for i, uri := range c.RedirectURIs {
		if err := validateRedirectURI(uri); err != nil {
			return fmt.Errorf("redirect_uris[%d]: %w", i, err)
		}
		if _, exists := seen[uri]; exists {
			return fmt.Errorf("redirect_uris[%d]: duplicate URI %q", i, uri)
		}
		seen[uri] = struct{}{}
	}
	switch c.AuthMethod {
	case AuthMethodBasic, AuthMethodPost:
	default:
		return fmt.Errorf("auth_method must be %q or %q", AuthMethodBasic, AuthMethodPost)
	}
	if len(c.Scopes) == 0 {
		return errors.New("scopes must contain at least openid")
	}
	hasOpenID := false
	seenScopes := make(map[string]struct{}, len(c.Scopes))
	for i, scope := range c.Scopes {
		if _, ok := supportedScopes[scope]; !ok {
			return fmt.Errorf("scopes[%d]: unsupported scope %q", i, scope)
		}
		if _, exists := seenScopes[scope]; exists {
			return fmt.Errorf("scopes[%d]: duplicate scope %q", i, scope)
		}
		seenScopes[scope] = struct{}{}
		if scope == ScopeOpenID {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		return errors.New("scopes must include openid")
	}
	return nil
}

// ValidateIssuer requires a bare https:// issuer without query, fragment, or path.
func ValidateIssuer(issuer string) error {
	if issuer == "" {
		return errors.New("issuer is empty")
	}
	if issuer != strings.TrimSpace(issuer) {
		return errors.New("issuer must not have surrounding whitespace")
	}
	if strings.HasSuffix(issuer, "/") {
		return errors.New("issuer must not end with a slash")
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("issuer scheme must be https")
	}
	if u.Host == "" {
		return errors.New("issuer host is missing")
	}
	if u.User != nil {
		return errors.New("issuer must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("issuer must not contain query or fragment")
	}
	if u.Path != "" {
		return errors.New("issuer must not contain a path")
	}
	return nil
}

// ValidatePort requires a canonical decimal TCP port.
func ValidatePort(port string) error {
	if port == "" {
		return errors.New("port is empty")
	}
	if port != strings.TrimSpace(port) {
		return errors.New("port must not have surrounding whitespace")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// ValidateUsername mirrors Headscale's username rules: at least 2 characters,
// starts with a letter, only letters/digits/-._ and at most one @.
func ValidateUsername(username string) error {
	if len(username) < 2 {
		return errors.New("must be at least 2 characters")
	}
	if !unicode.IsLetter(rune(username[0])) {
		return errors.New("must start with a letter")
	}
	atCount := 0
	for _, char := range username {
		switch {
		case unicode.IsLetter(char), unicode.IsDigit(char), char == '-', char == '.', char == '_':
		case char == '@':
			atCount++
			if atCount > 1 {
				return errors.New("must contain at most one @")
			}
		default:
			return fmt.Errorf("contains invalid character %q", char)
		}
	}
	return nil
}

// ValidateBcryptHash rejects plaintext values and malformed or weak bcrypt hashes.
func ValidateBcryptHash(hash string) error {
	if hash == "" {
		return errors.New("is required")
	}
	if strings.HasPrefix(hash, "$argon2") {
		return errors.New("only bcrypt hashes are supported")
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		return errors.New("must be a valid bcrypt hash, not plaintext")
	}
	if cost < MinBcryptCost {
		return fmt.Errorf("bcrypt cost %d is too low (minimum %d)", cost, MinBcryptCost)
	}
	return nil
}

func validateRedirectURI(uri string) error {
	if uri == "" {
		return errors.New("URI is empty")
	}
	if uri != strings.TrimSpace(uri) || hasWhitespaceOrControl(uri) {
		return errors.New("URI must not contain whitespace or control characters")
	}
	if strings.Contains(uri, "*") {
		return errors.New("wildcards are not allowed")
	}
	u, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("invalid URI: %w", err)
	}
	if !u.IsAbs() || u.Scheme != "https" {
		return errors.New("URI must be absolute https://")
	}
	if u.Host == "" {
		return errors.New("URI host is missing")
	}
	if u.User != nil {
		return errors.New("URI must not contain userinfo")
	}
	if u.Fragment != "" {
		return errors.New("URI must not contain a fragment")
	}
	return nil
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}
