// Package dingtalk implements DingTalk (钉钉) OAuth2 login.
//
// Uses the new v1.0 API (api.dingtalk.com) with standard OAuth2 flow.
// Note: DingTalk uses camelCase JSON and a custom auth header
// (x-acs-dingtalk-access-token) instead of standard Bearer token.
package dingtalk

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gtkit/httpc"
	"github.com/gtkit/socialauth"
)

const (
	providerName = "dingtalk"

	defaultAuthorizeURL = "https://login.dingtalk.com/oauth2/auth"
	defaultTokenURL     = "https://api.dingtalk.com/v1.0/oauth2/userAccessToken"
	defaultUserInfoURL  = "https://api.dingtalk.com/v1.0/contact/users/me"
	defaultTimeout      = 10 * time.Second
)

type Client struct {
	clientID, clientSecret, redirectURI  string
	authorizeURL, tokenURL, userInfoURL string
	hc                                  *httpc.Client
	logger                              httpc.Logger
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

// QRCodeURL returns the URL for DingTalk's embedded QR JS SDK.
// The JS SDK is at: https://g.alicdn.com/dingding/dinglogin/0.0.5/ddLogin.js
func (c *Client) QRCodeURL(state string, scopes []string) string {
	return c.buildURL(state, scopes)
}

func (c *Client) buildURL(state string, scopes []string) string {
	scope := "openid"
	if len(scopes) > 0 {
		scope = scopes[0]
		for _, s := range scopes[1:] {
			scope += " " + s
		}
	}
	v := url.Values{
		"client_id": {c.clientID}, "redirect_uri": {c.redirectURI},
		"response_type": {"code"}, "scope": {scope},
		"state": {state}, "prompt": {"consent"},
	}
	return c.authorizeURL + "?" + v.Encode()
}

// DingTalk uses camelCase JSON for token requests/responses.
type tokenReq struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Code         string `json:"code,omitempty"`
	GrantType    string `json:"grantType"`
	RefreshToken string `json:"refreshToken,omitempty"`
}

type tokenResp struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken,omitempty"`
	ExpireIn     int    `json:"expireIn"`
	// Error fields.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

func (c *Client) ExchangeToken(ctx context.Context, code string) (*socialauth.Token, error) {
	if code == "" {
		return nil, socialauth.ErrInvalidCode
	}
	body := tokenReq{
		ClientID: c.clientID, ClientSecret: c.clientSecret,
		Code: code, GrantType: "authorization_code",
	}
	return c.doToken(ctx, &body)
}

func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*socialauth.Token, error) {
	if refreshToken == "" {
		return nil, socialauth.ErrInvalidToken
	}
	body := tokenReq{
		ClientID: c.clientID, ClientSecret: c.clientSecret,
		GrantType: "refresh_token", RefreshToken: refreshToken,
	}
	return c.doToken(ctx, &body)
}

func (c *Client) doToken(ctx context.Context, body *tokenReq) (*socialauth.Token, error) {
	var resp tokenResp
	status, err := c.hc.PostJSON(ctx, c.tokenURL, body, &resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", socialauth.ErrNetworkError, err)
	}
	if resp.Code != "" {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Code: resp.Code,
			Description: resp.Message, StatusCode: status,
		}
	}
	if status < 200 || status >= 300 {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Description: fmt.Sprintf("status %d", status), StatusCode: status,
		}
	}
	return &socialauth.Token{
		AccessToken:  resp.AccessToken,
		RefreshToken: resp.RefreshToken,
		ExpiresIn:    resp.ExpireIn,
	}, nil
}

type userResp struct {
	Nick      string `json:"nick"`
	AvatarUrl string `json:"avatarUrl"`
	Mobile    string `json:"mobile"`
	OpenId    string `json:"openId"`
	UnionId   string `json:"unionId"`
	Email     string `json:"email"`
	StateCode string `json:"stateCode"`
	// Error fields.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// GetUserInfo retrieves user profile using DingTalk's custom header.
func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*socialauth.UserInfo, error) {
	if accessToken == "" {
		return nil, socialauth.ErrInvalidToken
	}

	// DingTalk uses a custom header instead of standard Bearer.
	headers := map[string]string{
		"x-acs-dingtalk-access-token": accessToken,
	}
	body, status, err := c.hc.GetRaw(ctx, c.userInfoURL, headers)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", socialauth.ErrNetworkError, err)
	}
	if status == http.StatusUnauthorized {
		return nil, socialauth.ErrTokenExpired
	}

	var u userResp
	if err := json.Unmarshal(body, &u); err != nil {
		return nil, fmt.Errorf("socialauth: dingtalk: decode userinfo: %w", err)
	}
	if u.Code != "" {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Code: u.Code,
			Description: u.Message, StatusCode: status,
		}
	}

	var raw map[string]any
	_ = json.Unmarshal(body, &raw)

	return &socialauth.UserInfo{
		OpenID: u.OpenId, UnionID: u.UnionId, Name: u.Nick,
		Email: u.Email, Mobile: u.Mobile, AvatarURL: u.AvatarUrl, Raw: raw,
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
