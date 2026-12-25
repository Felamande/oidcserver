package storage

import (
	"errors"
	"net/url"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/Felamande/oidcserver/config"
)

// IDTokenTTL is the lifetime of issued ID tokens.
const IDTokenTTL = 10 * time.Minute

const loginURLPath = "/login/username?authRequestID="

// Client is a confidential OAuth/OIDC client configured from config.json.
type Client struct {
	id                             string
	secretHash                     string
	redirectURIs                   []string
	postLogoutRedirectURIs         []string
	applicationType                op.ApplicationType
	authMethod                     oidc.AuthMethod
	authMethodName                 string
	loginURL                       func(string) string
	responseTypes                  []oidc.ResponseType
	grantTypes                     []oidc.GrantType
	accessTokenType                op.AccessTokenType
	idTokenUserinfoClaimsAssertion bool
	clockSkew                      time.Duration
	scopes                         []string
}

// NewClient builds a minimal confidential client from validated config.
func NewClient(cfg config.ClientConfig, postLogoutRedirectURIs []string) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var method oidc.AuthMethod
	switch cfg.AuthMethod {
	case config.AuthMethodBasic:
		method = oidc.AuthMethodBasic
	case config.AuthMethodPost:
		method = oidc.AuthMethodPost
	default:
		return nil, errors.New("unsupported client auth method")
	}
	return &Client{
		id:                     cfg.ID,
		secretHash:             cfg.SecretHash,
		redirectURIs:           append([]string(nil), cfg.RedirectURIs...),
		postLogoutRedirectURIs: append([]string(nil), postLogoutRedirectURIs...),
		applicationType:        op.ApplicationTypeWeb,
		authMethod:             method,
		authMethodName:         cfg.AuthMethod,
		loginURL: func(id string) string {
			return loginURLPath + url.QueryEscape(id)
		},
		responseTypes:                  []oidc.ResponseType{oidc.ResponseTypeCode},
		grantTypes:                     []oidc.GrantType{oidc.GrantTypeCode},
		accessTokenType:                op.AccessTokenTypeBearer,
		idTokenUserinfoClaimsAssertion: true,
		clockSkew:                      0,
		scopes:                         append([]string(nil), cfg.Scopes...),
	}, nil
}

// NewClients builds all clients from config and keys them by client_id.
func NewClients(cfg *config.Config) (map[string]*Client, error) {
	if cfg == nil {
		return nil, errors.New("config is nil")
	}
	clients := make(map[string]*Client, len(cfg.Clients))
	for _, clientCfg := range cfg.Clients {
		client, err := NewClient(clientCfg, cfg.PostLogoutRedirectURIs)
		if err != nil {
			return nil, err
		}
		if _, exists := clients[client.id]; exists {
			return nil, errors.New("duplicate client id")
		}
		clients[client.id] = client
	}
	if len(clients) == 0 {
		return nil, errors.New("no clients configured")
	}
	return clients, nil
}

func (c *Client) GetID() string { return c.id }

func (c *Client) RedirectURIs() []string {
	return append([]string(nil), c.redirectURIs...)
}

func (c *Client) PostLogoutRedirectURIs() []string {
	return append([]string(nil), c.postLogoutRedirectURIs...)
}

func (c *Client) ApplicationType() op.ApplicationType { return c.applicationType }

func (c *Client) AuthMethod() oidc.AuthMethod { return c.authMethod }

// AuthMethodName returns the configured wire auth method name.
func (c *Client) AuthMethodName() string { return c.authMethodName }

func (c *Client) ResponseTypes() []oidc.ResponseType {
	return append([]oidc.ResponseType(nil), c.responseTypes...)
}

func (c *Client) GrantTypes() []oidc.GrantType {
	return append([]oidc.GrantType(nil), c.grantTypes...)
}

func (c *Client) LoginURL(id string) string { return c.loginURL(id) }

func (c *Client) AccessTokenType() op.AccessTokenType { return c.accessTokenType }

func (c *Client) IDTokenLifetime() time.Duration { return IDTokenTTL }

func (c *Client) DevMode() bool { return false }

func (c *Client) RestrictAdditionalIdTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) RestrictAdditionalAccessTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

// IsScopeAllowed reports whether scope is configured for this client.
func (c *Client) IsScopeAllowed(scope string) bool { return c.AllowsScope(scope) }

// AllowsScope reports whether scope is configured for this client.
func (c *Client) AllowsScope(scope string) bool {
	for _, allowed := range c.scopes {
		if scope == allowed {
			return true
		}
	}
	return false
}

// AllowedScopes returns a copy of the client's configured scopes.
func (c *Client) AllowedScopes() []string { return append([]string(nil), c.scopes...) }

// HasRedirectURI checks exact redirect URI membership.
func (c *Client) HasRedirectURI(uri string) bool {
	for _, allowed := range c.redirectURIs {
		if uri == allowed {
			return true
		}
	}
	return false
}

func (c *Client) IDTokenUserinfoClaimsAssertion() bool { return c.idTokenUserinfoClaimsAssertion }

func (c *Client) ClockSkew() time.Duration { return c.clockSkew }
