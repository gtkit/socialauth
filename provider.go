// Package socialauth provides a unified interface for social login providers
// such as Feishu, WeChat Work, DingTalk, etc.
package socialauth

import "context"

// Provider defines the common interface for all social login providers.
type Provider interface {
	// Name returns the provider identifier, e.g. "feishu", "wechatwork", "dingtalk".
	Name() string

	// AuthURL constructs the authorization URL for redirect-based login.
	// state is mandatory for CSRF protection. scopes is optional.
	AuthURL(state string, scopes []string) string

	// QRCodeURL returns the URL for embedding a QR code via the provider's JS SDK.
	// May equal AuthURL for some providers.
	QRCodeURL(state string, scopes []string) string

	// ExchangeToken exchanges an authorization code for an access token.
	ExchangeToken(ctx context.Context, code string) (*Token, error)

	// RefreshToken refreshes an expired access token.
	RefreshToken(ctx context.Context, refreshToken string) (*Token, error)

	// GetUserInfo retrieves the user's profile using the access token.
	GetUserInfo(ctx context.Context, accessToken string) (*UserInfo, error)
}

// Token represents the OAuth2 token response.
type Token struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type,omitempty"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresIn int    `json:"refresh_expires_in,omitempty"`
	Scope            string `json:"scope,omitempty"`
}

// UserInfo represents the normalized user profile.
type UserInfo struct {
	OpenID    string         `json:"open_id"`
	UnionID   string         `json:"union_id,omitempty"`
	UserID    string         `json:"user_id,omitempty"`
	Name      string         `json:"name"`
	Email     string         `json:"email,omitempty"`
	Mobile    string         `json:"mobile,omitempty"`
	AvatarURL string         `json:"avatar_url,omitempty"`
	Raw       map[string]any `json:"raw,omitempty"`
}
