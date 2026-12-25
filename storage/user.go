package storage

import (
	"errors"

	"golang.org/x/crypto/bcrypt"

	"github.com/Felamande/oidcserver/config"
)

// User is the single fixed OIDC user.
type User struct {
	ID            string
	Username      string
	Email         string
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
	Locale        string
	Groups        []string
	PasswordHash  string
}

// UserStore exposes exactly one configured user.
type UserStore interface {
	GetUserByID(id string) *User
	GetUserByUsername(username string) *User
	CheckPassword(username, password string) bool
	ConfiguredUser() *User
}

// FixedUserStore is the single-user implementation of UserStore.
type FixedUserStore struct {
	user User
}

// NewFixedUserStore builds the single-user store from validated config.
func NewFixedUserStore(cfg config.UserConfig) (*FixedUserStore, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &FixedUserStore{
		user: User{
			ID:            cfg.Sub,
			Username:      cfg.Username,
			Email:         cfg.Email,
			EmailVerified: cfg.EmailVerified,
			Name:          cfg.Name,
			GivenName:     cfg.GivenName,
			FamilyName:    cfg.FamilyName,
			Locale:        cfg.Locale,
			Groups:        append([]string(nil), cfg.Groups...),
			PasswordHash:  cfg.PasswordHash,
		},
	}, nil
}

func cloneUser(u User) *User {
	u.Groups = append([]string(nil), u.Groups...)
	return &u
}

// GetUserByID returns the configured user only when id matches its sub.
func (s *FixedUserStore) GetUserByID(id string) *User {
	if s == nil || id == "" || id != s.user.ID {
		return nil
	}
	return cloneUser(s.user)
}

// GetUserByUsername returns the configured user only when username matches.
func (s *FixedUserStore) GetUserByUsername(username string) *User {
	if s == nil || username == "" || username != s.user.Username {
		return nil
	}
	return cloneUser(s.user)
}

// ConfiguredUser returns a copy of the single configured user.
func (s *FixedUserStore) ConfiguredUser() *User {
	if s == nil {
		return nil
	}
	return cloneUser(s.user)
}

// CheckPassword verifies the username and password against the configured
// fixed user using the persisted bcrypt hash.
func (s *FixedUserStore) CheckPassword(username, password string) bool {
	if s == nil || username == "" || password == "" || username != s.user.Username {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(s.user.PasswordHash), []byte(password)) == nil
}

var errInvalidCredentials = errors.New("invalid credentials")
