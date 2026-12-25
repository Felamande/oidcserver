package storage

import (
	"log/slog"
	"time"

	"golang.org/x/text/language"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// AuthRequest is the in-memory authorization request state.
type AuthRequest struct {
	ID            string
	CreationDate  time.Time
	ApplicationID string
	CallbackURI   string
	TransferState string
	Prompt        []string
	UiLocales     []language.Tag
	LoginHint     string
	MaxAuthAge    *time.Duration
	UserID        string
	Scopes        []string
	ResponseType  oidc.ResponseType
	ResponseMode  oidc.ResponseMode
	Nonce         string
	CodeChallenge *OIDCCodeChallenge

	expiresAt time.Time
	done      bool
	authTime  time.Time
}

func (a *AuthRequest) expired(now time.Time) bool {
	return !a.expiresAt.IsZero() && !now.Before(a.expiresAt)
}

// LogValue allows you to define which fields will be logged.
func (a *AuthRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", a.ID),
		slog.Time("creation_date", a.CreationDate),
		slog.Any("scopes", a.Scopes),
		slog.String("response_type", string(a.ResponseType)),
		slog.String("app_id", a.ApplicationID),
		slog.String("callback_uri", a.CallbackURI),
	)
}

func (a *AuthRequest) GetID() string { return a.ID }

func (a *AuthRequest) GetACR() string { return "" }

// GetAMR always reports password authentication.
func (a *AuthRequest) GetAMR() []string { return []string{"pwd"} }

func (a *AuthRequest) GetAudience() []string { return []string{a.ApplicationID} }

func (a *AuthRequest) GetAuthTime() time.Time { return a.authTime }

func (a *AuthRequest) GetClientID() string { return a.ApplicationID }

func (a *AuthRequest) GetCodeChallenge() *oidc.CodeChallenge {
	return CodeChallengeToOIDC(a.CodeChallenge)
}

func (a *AuthRequest) GetNonce() string { return a.Nonce }

func (a *AuthRequest) GetRedirectURI() string { return a.CallbackURI }

func (a *AuthRequest) GetResponseType() oidc.ResponseType { return a.ResponseType }

func (a *AuthRequest) GetResponseMode() oidc.ResponseMode { return a.ResponseMode }

func (a *AuthRequest) GetScopes() []string { return a.Scopes }

func (a *AuthRequest) GetState() string { return a.TransferState }

func (a *AuthRequest) GetSubject() string { return a.UserID }

func (a *AuthRequest) Done() bool { return a.done }

// PromptToInternal keeps supported prompt values.
func PromptToInternal(oidcPrompt oidc.SpaceDelimitedArray) []string {
	prompts := make([]string, 0, len(oidcPrompt))
	for _, prompt := range oidcPrompt {
		switch prompt {
		case oidc.PromptNone,
			oidc.PromptLogin,
			oidc.PromptConsent,
			oidc.PromptSelectAccount:
			prompts = append(prompts, prompt)
		}
	}
	return prompts
}

// MaxAgeToInternal converts max_age seconds to a duration.
func MaxAgeToInternal(maxAge *uint) *time.Duration {
	if maxAge == nil {
		return nil
	}
	dur := time.Duration(*maxAge) * time.Second
	return &dur
}

func authRequestToInternal(authReq *oidc.AuthRequest, userID string, now time.Time, ttl time.Duration) *AuthRequest {
	return &AuthRequest{
		CreationDate:  now,
		expiresAt:     now.Add(ttl),
		ApplicationID: authReq.ClientID,
		CallbackURI:   authReq.RedirectURI,
		TransferState: authReq.State,
		Prompt:        PromptToInternal(authReq.Prompt),
		UiLocales:     authReq.UILocales,
		LoginHint:     authReq.LoginHint,
		MaxAuthAge:    MaxAgeToInternal(authReq.MaxAge),
		UserID:        userID,
		Scopes:        append([]string(nil), authReq.Scopes...),
		ResponseType:  authReq.ResponseType,
		ResponseMode:  authReq.ResponseMode,
		Nonce:         authReq.Nonce,
		CodeChallenge: &OIDCCodeChallenge{
			Challenge: authReq.CodeChallenge,
			Method:    string(authReq.CodeChallengeMethod),
		},
	}
}

// OIDCCodeChallenge stores the PKCE challenge.
type OIDCCodeChallenge struct {
	Challenge string
	Method    string
}

// CodeChallengeToOIDC converts only S256 challenges; anything else is rejected.
func CodeChallengeToOIDC(challenge *OIDCCodeChallenge) *oidc.CodeChallenge {
	if challenge == nil || challenge.Method != "S256" || challenge.Challenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{
		Challenge: challenge.Challenge,
		Method:    oidc.CodeChallengeMethodS256,
	}
}
