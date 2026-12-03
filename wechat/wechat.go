// Package wechat implements WeChat Open Platform (微信开放平台) OAuth2 login.
//
// It supports two client-side entry points with a single backend implementation:
//
//  1. Mobile App login — the iOS/Android/HarmonyOS app integrates the WeChat SDK,
//     calls SendAuth to launch the WeChat app for authorization, and receives a
//     code on callback. The app then sends this code to your backend.
//
//  2. Website QR code login — the user scans a WeChat QR code on a web page.
//     After authorization, WeChat redirects to your callback URL with a code.
//
// Both modes use the same backend flow:
//
//	code → [Client.ExchangeToken] → [Client.GetUserInfo]
//
// Note: The ExchangeToken response already contains openid and unionid.
// If you only need the user's unique identifier, you can skip GetUserInfo.
//
// API endpoints:
//
//	Token:     GET https://api.weixin.qq.com/sns/oauth2/access_token
//	Refresh:   GET https://api.weixin.qq.com/sns/oauth2/refresh_token
//	UserInfo:  GET https://api.weixin.qq.com/sns/userinfo
//	QR Login:  https://open.weixin.qq.com/connect/qrconnect
package wechat

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gtkit/httpc"
	"github.com/gtkit/socialauth"
	"github.com/gtkit/socialauth/internal/httperror"
)

const (
	providerName = "wechat"

	// Website QR code login page (微信扫码登录).
	defaultQRConnectURL = "https://open.weixin.qq.com/connect/qrconnect"

	// Backend API endpoints.
	defaultTokenURL    = "https://api.weixin.qq.com/sns/oauth2/access_token"
	defaultRefreshURL  = "https://api.weixin.qq.com/sns/oauth2/refresh_token"
	defaultUserInfoURL = "https://api.weixin.qq.com/sns/userinfo"

	defaultTimeout = 10 * time.Second
)

// Client is a concurrency-safe WeChat OAuth2 client.
// All fields are read-only after construction.
type Client struct {
	appID, appSecret, redirectURI string

	qrConnectURL string
	tokenURL     string
	refreshURL   string
	userInfoURL  string

	hc     *httpc.Client
	logger socialauth.Logger
}

// Option configures a [Client].
type Option func(*Client)

// New creates a new WeChat OAuth2 [Client].
//
// appID and appSecret are from the WeChat Open Platform console.
// redirectURI is required for website QR login; for mobile app login it can
// be empty (the code is returned directly to the app via SDK callback).
func New(appID, appSecret, redirectURI string, opts ...Option) *Client {
	c := &Client{
		appID: appID, appSecret: appSecret, redirectURI: redirectURI,
		qrConnectURL: defaultQRConnectURL,
		tokenURL:     defaultTokenURL,
		refreshURL:   defaultRefreshURL,
		userInfoURL:  defaultUserInfoURL,
		hc:           httpc.New(httpc.WithTimeout(defaultTimeout)),
		logger:       socialauth.NopLogger{},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Name returns "wechat".
func (c *Client) Name() string { return providerName }

// AuthURL constructs the website QR code login URL for redirect-based login.
//
// For mobile app login, this method is not needed — the WeChat SDK handles
// the authorization flow natively. You may still call it if your app has
// a web fallback or companion website.
//
// scopes defaults to ["snsapi_login"] if nil or empty.
func (c *Client) AuthURL(state string, scopes []string) string {
	scope := "snsapi_login"
	if len(scopes) > 0 {
		scope = scopes[0]
		for _, s := range scopes[1:] {
			scope += "," + s
		}
	}
	v := url.Values{
		"appid":         {c.appID},
		"redirect_uri":  {c.redirectURI},
		"response_type": {"code"},
		"scope":         {scope},
		"state":         {state},
	}
	return c.qrConnectURL + "?" + v.Encode() + "#wechat_redirect"
}

// QRCodeURL is an alias for [Client.AuthURL] — the returned URL renders
// a QR code page when opened in a browser.
func (c *Client) QRCodeURL(state string, scopes []string) string {
	return c.AuthURL(state, scopes)
}

// --- Token types ---

// wxTokenResp represents the WeChat token API response.
// Note: WeChat includes openid and unionid directly in the token response,
// which is unusual compared to other OAuth2 providers.
type wxTokenResp struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	OpenID       string `json:"openid"`
	Scope        string `json:"scope"`
	UnionID      string `json:"unionid"`

	// Error fields — WeChat uses {errcode, errmsg} format.
	ErrCode int    `json:"errcode"`
	ErrMsg  string `json:"errmsg"`
}

// ExchangeToken exchanges an authorization code for an access token.
//
// The code comes from either:
//   - Mobile app: WeChat SDK callback delivers the code to the app,
//     which sends it to your backend API.
//   - Website: WeChat redirects to redirect_uri?code=CODE&state=STATE.
//
// Important: The returned [socialauth.Token] carries OpenID in the Scope
// field as "openid:xxx|unionid:yyy" for convenient downstream use.
// If you only need the unique user identifier, parse it from Token.Scope
// without calling GetUserInfo.
func (c *Client) ExchangeToken(ctx context.Context, code string) (*socialauth.Token, error) {
	if code == "" {
		return nil, socialauth.ErrInvalidCode
	}

	u := fmt.Sprintf("%s?appid=%s&secret=%s&code=%s&grant_type=authorization_code",
		c.tokenURL, c.appID, c.appSecret, code)

	c.logger.Debug("wechat: exchanging code for token")

	var resp wxTokenResp
	status, err := c.hc.GetJSON(ctx, u, nil, &resp)
	if err != nil {
		requestErr := httperror.WrapNetworkError("wechat: exchange token", err)
		c.logger.Error("wechat: token request failed", "error", requestErr.Error())
		return nil, requestErr
	}

	if resp.ErrCode != 0 {
		c.logger.Warn("wechat: token error",
			"errcode", resp.ErrCode, "errmsg", resp.ErrMsg)
		return nil, &socialauth.ProviderError{
			Provider:    providerName,
			Code:        fmt.Sprintf("%d", resp.ErrCode),
			Description: resp.ErrMsg,
			StatusCode:  status,
		}
	}

	c.logger.Info("wechat: token exchange successful",
		"openid", resp.OpenID, "expires_in", resp.ExpiresIn)

	// Carry openid in Scope for GetUserInfo.
	scopeWithIDs := fmt.Sprintf("openid:%s|unionid:%s", resp.OpenID, resp.UnionID)

	return &socialauth.Token{
		AccessToken:  resp.AccessToken,
		ExpiresIn:    resp.ExpiresIn,
		RefreshToken: resp.RefreshToken,
		Scope:        scopeWithIDs,
	}, nil
}

// RefreshToken refreshes an expired access token.
//
// WeChat's refresh_token is valid for 30 days. After expiration, the user
// must re-authorize. Note: if the access_token has not yet expired, calling
// refresh extends its TTL without changing the token value.
func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*socialauth.Token, error) {
	if refreshToken == "" {
		return nil, socialauth.ErrInvalidToken
	}

	u := fmt.Sprintf("%s?appid=%s&grant_type=refresh_token&refresh_token=%s",
		c.refreshURL, c.appID, refreshToken)

	c.logger.Debug("wechat: refreshing token")

	var resp wxTokenResp
	status, err := c.hc.GetJSON(ctx, u, nil, &resp)
	if err != nil {
		return nil, httperror.WrapNetworkError("wechat: refresh token", err)
	}

	if resp.ErrCode != 0 {
		return nil, &socialauth.ProviderError{
			Provider:    providerName,
			Code:        fmt.Sprintf("%d", resp.ErrCode),
			Description: resp.ErrMsg,
			StatusCode:  status,
		}
	}

	c.logger.Info("wechat: token refresh successful",
		"openid", resp.OpenID, "expires_in", resp.ExpiresIn)

	scopeWithIDs := fmt.Sprintf("openid:%s|unionid:%s", resp.OpenID, resp.UnionID)

	return &socialauth.Token{
		AccessToken:  resp.AccessToken,
		ExpiresIn:    resp.ExpiresIn,
		RefreshToken: resp.RefreshToken,
		Scope:        scopeWithIDs,
	}, nil
}

// --- UserInfo types ---

type wxUserInfoResp struct {
	OpenID     string   `json:"openid"`
	Nickname   string   `json:"nickname"`
	Sex        int      `json:"sex"`
	Province   string   `json:"province"`
	City       string   `json:"city"`
	Country    string   `json:"country"`
	HeadImgURL string   `json:"headimgurl"`
	Privilege  []string `json:"privilege"`
	UnionID    string   `json:"unionid"`

	ErrCode int    `json:"errcode"`
	ErrMsg  string `json:"errmsg"`
}

// GetUserInfo retrieves the user's profile from WeChat.
//
// The accessToken parameter should be the access_token from [ExchangeToken].
// WeChat's userinfo endpoint requires both access_token and openid as query
// parameters. The openid is extracted from Token.Scope (set by ExchangeToken).
//
// Usage:
//
//	token, _ := client.ExchangeToken(ctx, code)
//	// Pass "access_token|openid" format:
//	userInfo, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+extractOpenID(token.Scope))
//
// Or use the helper function [TokenOpenID] to extract the openid:
//
//	userInfo, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+wechat.TokenOpenID(token))
func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*socialauth.UserInfo, error) {
	if accessToken == "" {
		return nil, socialauth.ErrInvalidToken
	}

	// Parse "accessToken|openid" format.
	token, openid := accessToken, ""
	if idx := indexByte(accessToken, '|'); idx >= 0 {
		token = accessToken[:idx]
		openid = accessToken[idx+1:]
	}

	if openid == "" {
		return nil, fmt.Errorf("socialauth: wechat: openid is required, pass \"access_token|openid\" format: %w", socialauth.ErrInvalidToken)
	}

	u := fmt.Sprintf("%s?access_token=%s&openid=%s&lang=zh_CN",
		c.userInfoURL, token, openid)

	c.logger.Debug("wechat: fetching user info", "openid", openid)

	var resp wxUserInfoResp
	status, err := c.hc.GetJSON(ctx, u, nil, &resp)
	if err != nil {
		requestErr := httperror.WrapNetworkError("wechat: fetch user info", err)
		c.logger.Error("wechat: userinfo request failed", "error", requestErr.Error())
		return nil, requestErr
	}

	if resp.ErrCode != 0 {
		if resp.ErrCode == 40003 || resp.ErrCode == 40014 || resp.ErrCode == 42001 {
			return nil, socialauth.ErrTokenExpired
		}
		return nil, &socialauth.ProviderError{
			Provider:    providerName,
			Code:        fmt.Sprintf("%d", resp.ErrCode),
			Description: resp.ErrMsg,
			StatusCode:  status,
		}
	}

	c.logger.Info("wechat: user info retrieved",
		"openid", resp.OpenID, "nickname", resp.Nickname)

	return &socialauth.UserInfo{
		OpenID:    resp.OpenID,
		UnionID:   resp.UnionID,
		Name:      resp.Nickname,
		AvatarURL: resp.HeadImgURL,
		Raw: map[string]any{
			"openid":     resp.OpenID,
			"nickname":   resp.Nickname,
			"sex":        resp.Sex,
			"province":   resp.Province,
			"city":       resp.City,
			"country":    resp.Country,
			"headimgurl": resp.HeadImgURL,
			"privilege":  resp.Privilege,
			"unionid":    resp.UnionID,
		},
	}, nil
}

// --- Helper functions ---

// TokenOpenID extracts the openid from the Token.Scope field set by ExchangeToken.
// Returns empty string if not found.
func TokenOpenID(t *socialauth.Token) string {
	if t == nil {
		return ""
	}
	return extractField(t.Scope, "openid:")
}

// TokenUnionID extracts the unionid from the Token.Scope field set by ExchangeToken.
func TokenUnionID(t *socialauth.Token) string {
	if t == nil {
		return ""
	}
	return extractField(t.Scope, "unionid:")
}

// extractField extracts the value after prefix from a "|"-separated string.
// e.g. extractField("openid:abc|unionid:def", "openid:") returns "abc".
func extractField(s, prefix string) string {
	start := 0
	for start < len(s) {
		end := indexByte(s[start:], '|')
		var seg string
		if end < 0 {
			seg = s[start:]
			start = len(s)
		} else {
			seg = s[start : start+end]
			start += end + 1
		}
		if len(seg) > len(prefix) && seg[:len(prefix)] == prefix {
			return seg[len(prefix):]
		}
	}
	return ""
}

func indexByte(s string, b byte) int {
	for i := range len(s) {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// --- Options ---

// WithHTTPClient overrides the underlying HTTP client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.hc = httpc.New(httpc.WithHTTPClient(hc))
		}
	}
}

// WithLogger 设置微信登录的结构化日志记录器。
func WithLogger(l socialauth.Logger) Option {
	return func(c *Client) {
		if l != nil {
			c.logger = l
		}
	}
}

// WithTimeout overrides the HTTP client timeout (default 10s).
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.hc = httpc.New(httpc.WithTimeout(d))
		}
	}
}

// WithTokenURL overrides the token endpoint.
func WithTokenURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.tokenURL = u
		}
	}
}

// WithRefreshURL overrides the refresh endpoint.
func WithRefreshURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.refreshURL = u
		}
	}
}

// WithUserInfoURL overrides the userinfo endpoint.
func WithUserInfoURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.userInfoURL = u
		}
	}
}

// WithQRConnectURL overrides the website QR login page URL.
func WithQRConnectURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.qrConnectURL = u
		}
	}
}

// Compile-time interface check.
var _ socialauth.Provider = (*Client)(nil)
