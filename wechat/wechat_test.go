package wechat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gtkit/socialauth"
)

// --- testLogger ---

type testLogger struct {
	mu   sync.Mutex
	logs []string
}

func (l *testLogger) Debug(msg string, kv ...any) { l.record("DEBUG", msg) }
func (l *testLogger) Info(msg string, kv ...any)  { l.record("INFO", msg) }
func (l *testLogger) Warn(msg string, kv ...any)  { l.record("WARN", msg) }
func (l *testLogger) Error(msg string, kv ...any) { l.record("ERROR", msg+" "+fmt.Sprint(kv...)) }
func (l *testLogger) record(level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logs = append(l.logs, level+": "+msg)
}
func (l *testLogger) has(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.logs {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

// --- Name ---

func TestName(t *testing.T) {
	if New("id", "s", "u").Name() != "wechat" {
		t.Error("wrong name")
	}
}

// --- AuthURL ---

func TestAuthURL(t *testing.T) {
	c := New("wx_app", "secret", "https://example.com/cb")
	u := c.AuthURL("st123", nil)

	for _, want := range []string{
		"appid=wx_app", "state=st123", "scope=snsapi_login",
		"response_type=code", "#wechat_redirect",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q in %s", want, u)
		}
	}
}

func TestAuthURL_CustomScopes(t *testing.T) {
	u := New("id", "s", "u").AuthURL("st", []string{"snsapi_base", "snsapi_userinfo"})
	if !strings.Contains(u, "scope=snsapi_base") {
		t.Errorf("url = %s", u)
	}
}

func TestQRCodeURL_EqualsAuthURL(t *testing.T) {
	c := New("id", "s", "u")
	if c.AuthURL("s", nil) != c.QRCodeURL("s", nil) {
		t.Error("should match")
	}
}

// --- ExchangeToken ---

func TestExchangeToken_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s", r.Method)
		}
		// Verify query params.
		q := r.URL.Query()
		if q.Get("appid") == "" || q.Get("secret") == "" || q.Get("code") == "" {
			t.Error("missing query params")
		}
		if q.Get("grant_type") != "authorization_code" {
			t.Errorf("grant_type = %s", q.Get("grant_type"))
		}
		json.NewEncoder(w).Encode(wxTokenResp{
			AccessToken:  "wx_at_123",
			ExpiresIn:    7200,
			RefreshToken: "wx_rt_456",
			OpenID:       "o_abc",
			Scope:        "snsapi_userinfo",
			UnionID:      "u_def",
		})
	}))
	defer srv.Close()

	logger := &testLogger{}
	c := New("id", "secret", "u", WithTokenURL(srv.URL), WithLogger(logger))

	tok, err := c.ExchangeToken(t.Context(), "test_code")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if tok.AccessToken != "wx_at_123" {
		t.Errorf("AccessToken = %q", tok.AccessToken)
	}
	if tok.RefreshToken != "wx_rt_456" {
		t.Errorf("RefreshToken = %q", tok.RefreshToken)
	}
	if tok.ExpiresIn != 7200 {
		t.Errorf("ExpiresIn = %d", tok.ExpiresIn)
	}

	// Verify openid/unionid carried in Scope.
	if !strings.Contains(tok.Scope, "openid:o_abc") {
		t.Errorf("Scope missing openid: %q", tok.Scope)
	}
	if !strings.Contains(tok.Scope, "unionid:u_def") {
		t.Errorf("Scope missing unionid: %q", tok.Scope)
	}

	// Verify logger called.
	if !logger.has("token exchange successful") {
		t.Error("missing log")
	}
}

func TestExchangeToken_EmptyCode(t *testing.T) {
	_, err := New("id", "s", "u").ExchangeToken(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidCode) {
		t.Errorf("err = %v", err)
	}
}

func TestExchangeToken_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: 40029, ErrMsg: "invalid code"})
	}))
	defer srv.Close()

	logger := &testLogger{}
	c := New("id", "s", "u", WithTokenURL(srv.URL), WithLogger(logger))
	_, err := c.ExchangeToken(t.Context(), "bad_code")

	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err type = %T", err)
	}
	if pe.Code != "40029" || pe.Description != "invalid code" {
		t.Errorf("ProviderError = %+v", pe)
	}
	if !errors.Is(err, socialauth.ErrProviderError) {
		t.Error("should wrap ErrProviderError")
	}
	if !logger.has("wechat: token error") {
		t.Error("missing warn log")
	}
}

func TestNetworkErrorsRedactCredentials(t *testing.T) {
	const (
		appSecret    = "fake-wechat-secret"
		code         = "fake-wechat-code"
		refreshToken = "fake-wechat-refresh-token"
		accessToken  = "fake-wechat-access-token"
		dialDetail   = "fake-sensitive-dial-detail"
	)
	dialErr := fmt.Errorf("%s: %w", dialDetail, context.DeadlineExceeded)
	tests := []struct {
		name    string
		call    func(*Client, context.Context) error
		wantLog string
	}{
		{name: "exchange", call: func(c *Client, ctx context.Context) error {
			_, err := c.ExchangeToken(ctx, code)
			return err
		}, wantLog: "token request failed"},
		{name: "refresh", call: func(c *Client, ctx context.Context) error {
			_, err := c.RefreshToken(ctx, refreshToken)
			return err
		}},
		{name: "userinfo", call: func(c *Client, ctx context.Context) error {
			_, err := c.GetUserInfo(ctx, accessToken+"|user-id")
			return err
		}, wantLog: "userinfo request failed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			logger := &testLogger{}
			hc := &http.Client{Transport: &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, dialErr
				},
			}}
			c := New("app-id", appSecret, "", WithHTTPClient(hc), WithLogger(logger))

			err := test.call(c, t.Context())
			if !errors.Is(err, socialauth.ErrNetworkError) {
				t.Fatalf("错误类型为 %T，期望 ErrNetworkError", err)
			}
			if !errors.Is(err, dialErr) || !errors.Is(err, context.DeadlineExceeded) {
				t.Error("错误分类丢失了原始拨号错误或超时标记")
			}
			if _, ok := errors.AsType[*url.Error](err); ok {
				t.Error("错误链暴露了含请求 URL 的底层错误")
			}
			if test.wantLog != "" && !logger.has(test.wantLog) {
				t.Error("缺少请求失败日志")
			}
			text := fmt.Sprintf("%v\n%+v\n%#v", err, err, err)
			for _, sensitive := range []string{appSecret, code, refreshToken, accessToken, dialDetail} {
				if strings.Contains(text, sensitive) || logger.has(sensitive) {
					t.Error("错误文本或日志字段包含敏感值")
				}
			}
		})
	}
}

// --- RefreshToken ---

func TestRefreshToken_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("grant_type") != "refresh_token" {
			t.Errorf("grant_type = %s", q.Get("grant_type"))
		}
		if q.Get("refresh_token") != "old_rt" {
			t.Errorf("refresh_token = %s", q.Get("refresh_token"))
		}
		json.NewEncoder(w).Encode(wxTokenResp{
			AccessToken:  "new_at",
			ExpiresIn:    7200,
			RefreshToken: "new_rt",
			OpenID:       "o_abc",
		})
	}))
	defer srv.Close()

	tok, err := New("id", "s", "u", WithRefreshURL(srv.URL)).RefreshToken(t.Context(), "old_rt")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if tok.AccessToken != "new_at" || tok.RefreshToken != "new_rt" {
		t.Errorf("tok = %+v", tok)
	}
}

func TestRefreshToken_Empty(t *testing.T) {
	_, err := New("id", "s", "u").RefreshToken(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidToken) {
		t.Errorf("err = %v", err)
	}
}

func TestRefreshToken_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: -1, ErrMsg: "invalid Token"})
	}))
	defer srv.Close()

	_, err := New("id", "s", "u", WithRefreshURL(srv.URL)).RefreshToken(t.Context(), "bad")
	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v", err)
	}
}

// --- GetUserInfo ---

func TestGetUserInfo_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("access_token") != "wx_at" {
			t.Errorf("access_token = %s", q.Get("access_token"))
		}
		if q.Get("openid") != "o_123" {
			t.Errorf("openid = %s", q.Get("openid"))
		}
		json.NewEncoder(w).Encode(wxUserInfoResp{
			OpenID:     "o_123",
			Nickname:   "张三",
			Sex:        1,
			Province:   "广东",
			City:       "深圳",
			Country:    "中国",
			HeadImgURL: "https://wx.qlogo.cn/mmopen/xxx/0",
			UnionID:    "u_456",
		})
	}))
	defer srv.Close()

	logger := &testLogger{}
	c := New("id", "s", "u", WithUserInfoURL(srv.URL), WithLogger(logger))

	// Pass "access_token|openid" format.
	info, err := c.GetUserInfo(t.Context(), "wx_at|o_123")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if info.OpenID != "o_123" {
		t.Errorf("OpenID = %q", info.OpenID)
	}
	if info.Name != "张三" {
		t.Errorf("Name = %q", info.Name)
	}
	if info.UnionID != "u_456" {
		t.Errorf("UnionID = %q", info.UnionID)
	}
	if info.AvatarURL != "https://wx.qlogo.cn/mmopen/xxx/0" {
		t.Errorf("AvatarURL = %q", info.AvatarURL)
	}
	if info.Raw == nil {
		t.Error("Raw nil")
	}
	if info.Raw["province"] != "广东" {
		t.Errorf("Raw province = %v", info.Raw["province"])
	}
	if !logger.has("user info retrieved") {
		t.Error("missing log")
	}
}

func TestGetUserInfo_EmptyToken(t *testing.T) {
	_, err := New("id", "s", "u").GetUserInfo(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidToken) {
		t.Errorf("err = %v", err)
	}
}

func TestGetUserInfo_MissingOpenID(t *testing.T) {
	_, err := New("id", "s", "u").GetUserInfo(t.Context(), "token_without_pipe")
	if !errors.Is(err, socialauth.ErrInvalidToken) {
		t.Errorf("err = %v, want ErrInvalidToken", err)
	}
}

func TestGetUserInfo_TokenExpired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxUserInfoResp{ErrCode: 42001, ErrMsg: "access_token expired"})
	}))
	defer srv.Close()

	_, err := New("id", "s", "u", WithUserInfoURL(srv.URL)).GetUserInfo(t.Context(), "tok|oid")
	if !errors.Is(err, socialauth.ErrTokenExpired) {
		t.Errorf("err = %v, want ErrTokenExpired", err)
	}
}

func TestGetUserInfo_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxUserInfoResp{ErrCode: 40003, ErrMsg: "invalid openid"})
	}))
	defer srv.Close()

	_, err := New("id", "s", "u", WithUserInfoURL(srv.URL)).GetUserInfo(t.Context(), "tok|oid")
	// 40003 maps to ErrTokenExpired in our implementation.
	if !errors.Is(err, socialauth.ErrTokenExpired) {
		t.Errorf("err = %v", err)
	}
}

// --- Helper functions ---

func TestTokenOpenID(t *testing.T) {
	tok := &socialauth.Token{Scope: "openid:o_abc|unionid:u_def"}
	if got := TokenOpenID(tok); got != "o_abc" {
		t.Errorf("TokenOpenID = %q", got)
	}
}

func TestTokenUnionID(t *testing.T) {
	tok := &socialauth.Token{Scope: "openid:o_abc|unionid:u_def"}
	if got := TokenUnionID(tok); got != "u_def" {
		t.Errorf("TokenUnionID = %q", got)
	}
}

func TestTokenOpenID_Nil(t *testing.T) {
	if got := TokenOpenID(nil); got != "" {
		t.Errorf("TokenOpenID(nil) = %q", got)
	}
}

func TestTokenOpenID_Empty(t *testing.T) {
	if got := TokenOpenID(&socialauth.Token{}); got != "" {
		t.Errorf("got = %q", got)
	}
}

func TestExtractField(t *testing.T) {
	tests := []struct {
		s, prefix, want string
	}{
		{"openid:abc|unionid:def", "openid:", "abc"},
		{"openid:abc|unionid:def", "unionid:", "def"},
		{"openid:abc|unionid:def", "missing:", ""},
		{"", "openid:", ""},
		{"openid:|unionid:def", "openid:", ""},
	}
	for _, tt := range tests {
		if got := extractField(tt.s, tt.prefix); got != tt.want {
			t.Errorf("extractField(%q, %q) = %q, want %q", tt.s, tt.prefix, got, tt.want)
		}
	}
}

func TestIndexByte(t *testing.T) {
	if indexByte("a|b", '|') != 1 {
		t.Error("wrong")
	}
	if indexByte("abc", '|') != -1 {
		t.Error("wrong")
	}
	if indexByte("", '|') != -1 {
		t.Error("wrong")
	}
}

// --- Concurrency ---

func TestConcurrent_ExchangeToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{
			AccessToken: "at", ExpiresIn: 7200, OpenID: "oid",
		})
	}))
	defer srv.Close()

	c := New("id", "s", "u", WithTokenURL(srv.URL))
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for range 50 {
		wg.Go(func() {
			if _, err := c.ExchangeToken(t.Context(), "code"); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// --- Options ---

func TestOptions_Nil(t *testing.T) {
	c := New("id", "s", "u",
		WithHTTPClient(nil), WithLogger(nil), WithTimeout(0),
		WithTokenURL(""), WithRefreshURL(""), WithUserInfoURL(""), WithQRConnectURL(""),
	)
	if c.tokenURL != defaultTokenURL {
		t.Error("should keep defaults")
	}
}

// --- Interface compliance ---

var _ socialauth.Provider = (*Client)(nil)
