// Package wechatwork implements WeChat Work (企业微信) OAuth2 login.
//
// WeChat Work uses a non-standard OAuth2 flow:
//  1. Obtain access_token using corpid + corpsecret (independent of user code)
//  2. Redirect user to QR scan page, get authorization code on callback
//  3. Use access_token + code to get user identity (userid)
//  4. Optionally get detailed user info with user_ticket
//
// The access_token has a 2-hour TTL and must be cached. This client provides
// an auto-refresh mechanism using [sync.OnceValue] with TTL tracking.
package wechatwork

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/gtkit/httpc"
	"github.com/gtkit/socialauth"
	"github.com/gtkit/socialauth/internal/httperror"
)

const (
	providerName = "wechatwork"

	defaultQRConnectURL  = "https://open.work.weixin.qq.com/wwopen/sso/qrConnect"
	defaultTokenURL      = "https://qyapi.weixin.qq.com/cgi-bin/gettoken"
	defaultUserInfoURL   = "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo"
	defaultUserDetailURL = "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserdetail"
	defaultTimeout       = 10 * time.Second
)

// Client is a concurrency-safe WeChat Work OAuth2 client.
type Client struct {
	corpID, corpSecret, agentID, redirectURI string
	qrConnectURL, tokenURL, userInfoURL      string
	userDetailURL                            string
	hc                                       *httpc.Client

	// access_token cache with auto-refresh.
	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

type Option func(*Client)

func New(corpID, corpSecret, agentID, redirectURI string, opts ...Option) *Client {
	c := &Client{
		corpID: corpID, corpSecret: corpSecret, agentID: agentID, redirectURI: redirectURI,
		qrConnectURL: defaultQRConnectURL, tokenURL: defaultTokenURL,
		userInfoURL: defaultUserInfoURL, userDetailURL: defaultUserDetailURL,
		hc: httpc.New(httpc.WithTimeout(defaultTimeout)),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *Client) Name() string { return providerName }

// AuthURL constructs the WeChat Work QR code scan login URL.
func (c *Client) AuthURL(state string, _ []string) string {
	v := url.Values{
		"appid": {c.corpID}, "agentid": {c.agentID},
		"redirect_uri": {c.redirectURI}, "state": {state},
	}
	return c.qrConnectURL + "?" + v.Encode()
}

// QRCodeURL returns the URL for the WeChat Work embedded QR JS SDK.
// The JS SDK is at: https://wwcdn.weixin.qq.com/node/wework/wwopen/js/wwLogin-1.2.7.js
func (c *Client) QRCodeURL(state string, scopes []string) string {
	return c.AuthURL(state, scopes)
}

// ExchangeToken obtains the corp access_token (not user token).
// WeChat Work's access_token is independent of the authorization code.
// The returned Token.AccessToken is the corp-level token needed for GetUserInfo.
// The code parameter is stored in Token.Scope for later use in GetUserInfo.
func (c *Client) ExchangeToken(ctx context.Context, code string) (*socialauth.Token, error) {
	if code == "" {
		return nil, socialauth.ErrInvalidCode
	}
	accessToken, err := c.getAccessToken(ctx)
	if err != nil {
		return nil, err
	}
	return &socialauth.Token{
		AccessToken: accessToken,
		ExpiresIn:   7200,
		Scope:       code, // Carry the code for GetUserInfo.
	}, nil
}

// RefreshToken is not supported by WeChat Work's login flow.
func (c *Client) RefreshToken(_ context.Context, _ string) (*socialauth.Token, error) {
	return nil, socialauth.ErrRefreshNotSupported
}

// wxTokenResp is the gettoken API response.
type wxTokenResp struct {
	ErrCode     int    `json:"errcode"`
	ErrMsg      string `json:"errmsg"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

// getAccessToken returns a cached or fresh corp access_token.
// Thread-safe: uses mutex to prevent thundering herd on token refresh.
func (c *Client) getAccessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Return cached token if still valid (with 5-minute safety margin).
	if c.cachedToken != "" && time.Now().Before(c.tokenExpiry.Add(-5*time.Minute)) {
		return c.cachedToken, nil
	}

	u := fmt.Sprintf("%s?corpid=%s&corpsecret=%s", c.tokenURL, c.corpID, c.corpSecret)
	var resp wxTokenResp
	status, err := c.hc.GetJSON(ctx, u, nil, &resp)
	if err != nil {
		return "", httperror.WrapNetworkError("wechatwork: fetch corporate access token", err)
	}
	if resp.ErrCode != 0 {
		return "", &socialauth.ProviderError{
			Provider: providerName, Code: fmt.Sprintf("%d", resp.ErrCode),
			Description: resp.ErrMsg, StatusCode: status,
		}
	}

	c.cachedToken = resp.AccessToken
	c.tokenExpiry = time.Now().Add(time.Duration(resp.ExpiresIn) * time.Second)
	return c.cachedToken, nil
}

// wxUserInfoResp handles WeChat Work's mixed-case JSON.
type wxUserInfoResp struct {
	ErrCode        int    `json:"errcode"`
	ErrMsg         string `json:"errmsg"`
	UserID         string `json:"userid"`
	UserTicket     string `json:"user_ticket"`
	OpenID         string `json:"OpenId"` // WeChat Work uses PascalCase here!
	ExternalUserID string `json:"external_userid"`
}

// wxUserDetailResp handles user detail.
type wxUserDetailResp struct {
	ErrCode int    `json:"errcode"`
	ErrMsg  string `json:"errmsg"`
	UserID  string `json:"userid"`
	Name    string `json:"name"`
	Avatar  string `json:"avatar"`
	Mobile  string `json:"mobile"`
	Email   string `json:"email"`
	Gender  string `json:"gender"`
}

// GetUserInfo retrieves the user identity. The accessToken parameter must be
// the corp access_token, and the code must be passed in via Token.Scope
// from ExchangeToken.
//
// Typical usage:
//
//	token, _ := client.ExchangeToken(ctx, code)
//	userInfo, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+token.Scope)
//
// Or more conveniently, pass "accessToken|code" as the accessToken parameter.
// If the separator "|" is found, the right part is used as the code.
func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*socialauth.UserInfo, error) {
	if accessToken == "" {
		return nil, socialauth.ErrInvalidToken
	}

	// Parse "accessToken|code" format.
	token, code := accessToken, ""
	if idx := findByte(accessToken, '|'); idx >= 0 {
		token = accessToken[:idx]
		code = accessToken[idx+1:]
	}

	if code == "" {
		return nil, socialauth.ErrInvalidCode
	}

	// Step 1: Get user identity (userid) with access_token + code.
	u := fmt.Sprintf("%s?access_token=%s&code=%s", c.userInfoURL, token, code)
	var resp wxUserInfoResp
	status, err := c.hc.GetJSON(ctx, u, nil, &resp)
	if err != nil {
		return nil, httperror.WrapNetworkError("wechatwork: fetch user info", err)
	}
	if resp.ErrCode != 0 {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Code: fmt.Sprintf("%d", resp.ErrCode),
			Description: resp.ErrMsg, StatusCode: status,
		}
	}

	userInfo := &socialauth.UserInfo{
		OpenID: resp.OpenID,
		UserID: resp.UserID,
	}

	// Step 2: If user_ticket is available, get detailed info.
	if resp.UserTicket != "" {
		detail, err := c.getUserDetail(ctx, token, resp.UserTicket)
		if err == nil && detail != nil {
			userInfo.Name = detail.Name
			userInfo.AvatarURL = detail.Avatar
			userInfo.Mobile = detail.Mobile
			userInfo.Email = detail.Email
		}
	}

	return userInfo, nil
}

func (c *Client) getUserDetail(ctx context.Context, accessToken, userTicket string) (*wxUserDetailResp, error) {
	u := fmt.Sprintf("%s?access_token=%s", c.userDetailURL, accessToken)
	body := map[string]string{"user_ticket": userTicket}
	var resp wxUserDetailResp
	status, err := c.hc.PostJSON(ctx, u, body, &resp)
	if err != nil {
		return nil, httperror.WrapNetworkError("wechatwork: fetch user detail", err)
	}
	if resp.ErrCode != 0 {
		return nil, &socialauth.ProviderError{
			Provider: providerName, Code: fmt.Sprintf("%d", resp.ErrCode),
			Description: resp.ErrMsg, StatusCode: status,
		}
	}
	return &resp, nil
}

func findByte(s string, b byte) int {
	for i := range len(s) {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// --- Options ---

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.hc = httpc.New(httpc.WithHTTPClient(hc))
		}
	}
}

// WithLogger 为兼容现有调用保留，企业微信客户端目前不输出日志。
func WithLogger(_ socialauth.Logger) Option {
	return func(*Client) {}
}

func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.hc = httpc.New(httpc.WithTimeout(d))
		}
	}
}
func WithTokenURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.tokenURL = u
		}
	}
}
func WithUserInfoURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.userInfoURL = u
		}
	}
}
func WithUserDetailURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.userDetailURL = u
		}
	}
}
func WithQRConnectURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.qrConnectURL = u
		}
	}
}

var _ socialauth.Provider = (*Client)(nil)
