package wechatwork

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

func TestName(t *testing.T) {
	if New("c", "s", "a", "u").Name() != "wechatwork" {
		t.Error("wrong")
	}
}

func TestAuthURL(t *testing.T) {
	c := New("corp1", "s", "agent1", "https://e.com/cb")
	u := c.AuthURL("st", nil)
	for _, want := range []string{"appid=corp1", "agentid=agent1", "state=st"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q in %s", want, u)
		}
	}
}

func TestExchangeToken_Success(t *testing.T) {
	// Mock gettoken endpoint.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: 0, ErrMsg: "ok", AccessToken: "corp_at", ExpiresIn: 7200})
	}))
	defer srv.Close()

	c := New("corp", "secret", "agent", "https://e.com/cb", WithTokenURL(srv.URL))
	tok, err := c.ExchangeToken(t.Context(), "user_code")
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "corp_at" {
		t.Errorf("token = %+v", tok)
	}
	if tok.Scope != "user_code" {
		t.Errorf("code not carried in Scope: %q", tok.Scope)
	}
}

func TestExchangeToken_EmptyCode(t *testing.T) {
	_, err := New("c", "s", "a", "u").ExchangeToken(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidCode) {
		t.Errorf("err = %v", err)
	}
}

func TestExchangeToken_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: 40013, ErrMsg: "invalid corpid"})
	}))
	defer srv.Close()
	_, err := New("c", "s", "a", "u", WithTokenURL(srv.URL)).ExchangeToken(t.Context(), "code")
	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v", err)
	}
	if pe.Code != "40013" {
		t.Errorf("code = %q", pe.Code)
	}
}

func TestExchangeToken_TokenCaching(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: 0, AccessToken: "cached_at", ExpiresIn: 7200})
	}))
	defer srv.Close()

	c := New("c", "s", "a", "u", WithTokenURL(srv.URL))
	c.ExchangeToken(t.Context(), "code1")
	c.ExchangeToken(t.Context(), "code2")
	if calls != 1 {
		t.Errorf("gettoken called %d times, want 1 (cached)", calls)
	}
}

func TestRefreshToken_NotSupported(t *testing.T) {
	_, err := New("c", "s", "a", "u").RefreshToken(t.Context(), "rt")
	if !errors.Is(err, socialauth.ErrRefreshNotSupported) {
		t.Errorf("err = %v", err)
	}
}

func TestGetUserInfo_Success(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cgi-bin/auth/getuserinfo", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxUserInfoResp{ErrCode: 0, UserID: "zhangsan", UserTicket: "ticket1", OpenID: "open1"})
	})
	mux.HandleFunc("POST /cgi-bin/auth/getuserdetail", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxUserDetailResp{ErrCode: 0, UserID: "zhangsan", Name: "张三", Avatar: "https://a/1.jpg", Email: "z@e.com"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New("c", "s", "a", "u",
		WithUserInfoURL(srv.URL+"/cgi-bin/auth/getuserinfo"),
		WithUserDetailURL(srv.URL+"/cgi-bin/auth/getuserdetail"),
	)
	info, err := c.GetUserInfo(t.Context(), "corp_token|user_code")
	if err != nil {
		t.Fatal(err)
	}
	if info.UserID != "zhangsan" || info.Name != "张三" {
		t.Errorf("info = %+v", info)
	}
	if info.OpenID != "open1" {
		t.Errorf("OpenID = %q", info.OpenID)
	}
}

func TestGetUserInfo_EmptyToken(t *testing.T) {
	_, err := New("c", "s", "a", "u").GetUserInfo(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidToken) {
		t.Errorf("err = %v", err)
	}
}

func TestGetUserInfo_NoCode(t *testing.T) {
	_, err := New("c", "s", "a", "u").GetUserInfo(t.Context(), "token_only")
	if !errors.Is(err, socialauth.ErrInvalidCode) {
		t.Errorf("err = %v", err)
	}
}

func TestGetUserInfo_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxUserInfoResp{ErrCode: 40029, ErrMsg: "invalid code"})
	}))
	defer srv.Close()
	c := New("c", "s", "a", "u", WithUserInfoURL(srv.URL))
	_, err := c.GetUserInfo(t.Context(), "tok|code")
	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err type = %T", err)
	}
}

func TestConcurrent_ExchangeToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: 0, AccessToken: "at", ExpiresIn: 7200})
	}))
	defer srv.Close()
	c := New("c", "s", "a", "u", WithTokenURL(srv.URL))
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

func TestNetworkErrorsRedactCredentials(t *testing.T) {
	const (
		corpSecret  = "fake-wechatwork-secret"
		code        = "fake-wechatwork-code"
		accessToken = "fake-wechatwork-access-token"
		userTicket  = "fake-wechatwork-ticket"
	)
	dialErr := fmt.Errorf("%s: %w", userTicket, context.Canceled)
	tests := []struct {
		name string
		call func(*Client, context.Context) error
	}{
		{name: "exchange", call: func(c *Client, ctx context.Context) error {
			_, err := c.ExchangeToken(ctx, code)
			return err
		}},
		{name: "userinfo", call: func(c *Client, ctx context.Context) error {
			_, err := c.GetUserInfo(ctx, accessToken+"|"+code)
			return err
		}},
		{name: "userdetail", call: func(c *Client, ctx context.Context) error {
			_, err := c.getUserDetail(ctx, accessToken, userTicket)
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hc := &http.Client{Transport: &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, dialErr
				},
			}}
			c := New("corp-id", corpSecret, "agent-id", "", WithHTTPClient(hc))

			err := test.call(c, t.Context())
			if !errors.Is(err, socialauth.ErrNetworkError) {
				t.Errorf("错误类型为 %T，期望 ErrNetworkError", err)
			}
			if !errors.Is(err, dialErr) || !errors.Is(err, context.Canceled) {
				t.Error("错误分类丢失了原始拨号错误或取消标记")
			}
			if _, ok := errors.AsType[*url.Error](err); ok {
				t.Error("错误链暴露了含请求 URL 的底层错误")
			}
			text := fmt.Sprintf("%v\n%+v\n%#v", err, err, err)
			for _, sensitive := range []string{corpSecret, code, accessToken, userTicket} {
				if strings.Contains(text, sensitive) {
					t.Error("错误文本包含敏感值")
				}
			}
		})
	}
}

func TestFindByte(t *testing.T) {
	if findByte("a|b", '|') != 1 {
		t.Error("wrong")
	}
	if findByte("abc", '|') != -1 {
		t.Error("wrong")
	}
	if findByte("", '|') != -1 {
		t.Error("wrong")
	}
}

var _ socialauth.Provider = (*Client)(nil)
