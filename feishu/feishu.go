// Package feishu implements Feishu (Lark) OAuth2 login.
//
// Uses the v2 API (authen/v2/oauth/token) which follows RFC 6749.
// Supports both redirect-based login and embedded QR code SDK.
package feishu

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gtkit/httpc"
	"github.com/gtkit/socialauth"
)

const (
	providerName = "feishu"

	defaultAuthorizeURL = "https://passport.feishu.cn/suite/passport/oauth/authorize"
	defaultTokenURL     = "https://open.feishu.cn/open-apis/authen/v2/oauth/token"
	defaultUserInfoURL  = "https://passport.feishu.cn/suite/passport/oauth/userinfo"
	defaultTimeout      = 10 * time.Second
)

type Client struct {
	clientID, clientSecret, redirectURI    string
	authorizeURL, tokenURL, userInfoURL   string
	hc                                    *httpc.Client
	logger                                httpc.Logger
}

type Option func(*Client)

func New(clientID, clientSecret, redirectURI string, opts ...Option) *Client {
	c := &Client{
		clientID: clientID, clientSecret: clientSecret, redirectURI: redirectURI,
		authorizeURL: defaultAuthorizeURL, tokenURL: defaultTokenURL, userInfoURL: defaultUserInfoURL,
		hc: httpc.New(httpc.WithTimeout(defaultTimeout)), logger: httpc.NopLogger{},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *Client) Name() string { return providerName }

func (c *Client) AuthURL(state string, scopes []string) string {
	return c.buildURL(state, scopes)
}

func (c *Client) QRCodeURL(state string, scopes []string) string {
	return c.buildURL(state, scopes)
}

func (c *Client) buildURL(state string, scopes []string) string {
	v := url.Values{
		"client_id": {c.clientID}, "redirect_uri": {c.redirectURI},
		"response_type": {"code"}, "state": {state},
	}
	if len(scopes) > 0 {
		v.Set("scope", strings.Join(scopes, " "))
	}
	return c.authorizeURL + "?" + v.Encode()
}

func (c *Client) ExchangeToken(ctx context.Context, code string) (*socialauth.Token, error) {
	if code == "" {
		return nil, socialauth.ErrInvalidCode
	}
	body := map[string]string{
		"client_id": c.clientID, "client_secret": c.clientSecret,
		"code": code, "grant_type": "authorization_code", "redirect_uri": c.redirectURI,
	}
	return c.doToken(ctx, body)
}

func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*socialauth.Token, error) {
	if refreshToken == "" {
		return nil, socialauth.ErrInvalidToken
	}
	body := map[string]string{
		"client_id": c.clientID, "client_secret": c.clientSecret,
		"grant_type": "refresh_token", "refresh_token": refreshToken,
	}
	return c.doToken(ctx, body)
}

type tokenResp struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresIn int    `json:"refresh_expires_in,omitempty"`
	Scope            string `json:"scope,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func (c *Client) doToken(ctx context.Context, body map[string]string) (*socialauth.Token, error) {
	var resp tokenResp
	status, err := c.hc.PostJSON(ctx, c.tokenURL, body, &resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", socialauth.ErrNetworkError, err)
	}
	if resp.Error != "" {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Code: resp.Error,
			Description: resp.ErrorDescription, StatusCode: status,
		}
	}
	if status < 200 || status >= 300 {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Description: fmt.Sprintf("status %d", status), StatusCode: status,
		}
	}
	return &socialauth.Token{
		AccessToken: resp.AccessToken, TokenType: resp.TokenType, ExpiresIn: resp.ExpiresIn,
		RefreshToken: resp.RefreshToken, RefreshExpiresIn: resp.RefreshExpiresIn, Scope: resp.Scope,
	}, nil
}

type userResp struct {
	Sub     string `json:"sub"`
	Name    string `json:"name"`
	Picture string `json:"picture,omitempty"`
	Email   string `json:"email,omitempty"`
	Mobile  string `json:"mobile,omitempty"`
	OpenID  string `json:"open_id,omitempty"`
	UnionID string `json:"union_id,omitempty"`
}

func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*socialauth.UserInfo, error) {
	if accessToken == "" {
		return nil, socialauth.ErrInvalidToken
	}
	headers := map[string]string{"Authorization": "Bearer " + accessToken}
	body, status, err := c.hc.GetRaw(ctx, c.userInfoURL, headers)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", socialauth.ErrNetworkError, err)
	}
	if status == http.StatusUnauthorized {
		return nil, socialauth.ErrTokenExpired
	}
	if status < 200 || status >= 300 {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Description: fmt.Sprintf("status %d", status), StatusCode: status,
		}
	}
	var u userResp
	if err := json.Unmarshal(body, &u); err != nil {
		return nil, fmt.Errorf("socialauth: feishu: decode userinfo: %w", err)
	}
	var raw map[string]any
	_ = json.Unmarshal(body, &raw)

	openID := u.OpenID
	if openID == "" {
		openID = u.Sub
	}
	avatar := u.Picture
	return &socialauth.UserInfo{
		OpenID: openID, UnionID: u.UnionID, Name: u.Name,
		Email: u.Email, Mobile: u.Mobile, AvatarURL: avatar, Raw: raw,
	}, nil
}

// --- Options ---

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) { if hc != nil { c.hc = httpc.New(httpc.WithHTTPClient(hc)) } }
}
func WithLogger(l httpc.Logger) Option {
	return func(c *Client) { if l != nil { c.logger = l } }
}
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { if d > 0 { c.hc = httpc.New(httpc.WithTimeout(d)) } }
}
func WithAuthorizeURL(u string) Option {
	return func(c *Client) { if u != "" { c.authorizeURL = u } }
}
func WithTokenURL(u string) Option {
	return func(c *Client) { if u != "" { c.tokenURL = u } }
}
func WithUserInfoURL(u string) Option {
	return func(c *Client) { if u != "" { c.userInfoURL = u } }
}

var _ socialauth.Provider = (*Client)(nil)
