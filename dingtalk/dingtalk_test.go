package dingtalk

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gtkit/socialauth"
)

func TestName(t *testing.T) {
	if New("id", "s", "u").Name() != "dingtalk" { t.Error("wrong") }
}

func TestAuthURL(t *testing.T) {
	c := New("dk_app", "s", "https://e.com/cb")
	u := c.AuthURL("st", nil)
	for _, want := range []string{"client_id=dk_app", "state=st", "scope=openid", "prompt=consent"} {
		if !strings.Contains(u, want) { t.Errorf("missing %q in %s", want, u) }
	}
}

func TestAuthURL_CustomScopes(t *testing.T) {
	u := New("id", "s", "u").AuthURL("st", []string{"openid", "corpid"})
	if !strings.Contains(u, "scope=openid") { t.Errorf("url = %s", u) }
}

func TestQRCodeURL_EqualsAuthURL(t *testing.T) {
	c := New("id", "s", "u")
	if c.AuthURL("s", nil) != c.QRCodeURL("s", nil) { t.Error("should match") }
}

func TestExchangeToken_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { t.Errorf("method = %s", r.Method) }
		var body tokenReq
		json.NewDecoder(r.Body).Decode(&body)
		if body.ClientID == "" || body.GrantType != "authorization_code" { t.Error("bad body") }
		json.NewEncoder(w).Encode(tokenResp{AccessToken: "dt_at", RefreshToken: "dt_rt", ExpireIn: 7200})
	}))
	defer srv.Close()
	tok, err := New("id", "s", "u", WithTokenURL(srv.URL)).ExchangeToken(t.Context(), "code")
	if err != nil { t.Fatal(err) }
	if tok.AccessToken != "dt_at" || tok.RefreshToken != "dt_rt" { t.Errorf("tok = %+v", tok) }
}

func TestExchangeToken_EmptyCode(t *testing.T) {
	_, err := New("id", "s", "u").ExchangeToken(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidCode) { t.Errorf("err = %v", err) }
}

func TestExchangeToken_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tokenResp{Code: "invalidCode", Message: "code expired"})
	}))
	defer srv.Close()
	_, err := New("id", "s", "u", WithTokenURL(srv.URL)).ExchangeToken(t.Context(), "bad")
	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) || pe.Code != "invalidCode" { t.Errorf("err = %v", err) }
}

func TestExchangeToken_NetworkError(t *testing.T) {
	c := New("id", "s", "u", WithTokenURL("http://127.0.0.1:1"))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := c.ExchangeToken(ctx, "code")
	if !errors.Is(err, socialauth.ErrNetworkError) { t.Errorf("err = %v", err) }
}

func TestRefreshToken_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body tokenReq
		json.NewDecoder(r.Body).Decode(&body)
		if body.GrantType != "refresh_token" { t.Error("wrong grant_type") }
		json.NewEncoder(w).Encode(tokenResp{AccessToken: "new_at", RefreshToken: "new_rt", ExpireIn: 7200})
	}))
	defer srv.Close()
	tok, err := New("id", "s", "u", WithTokenURL(srv.URL)).RefreshToken(t.Context(), "old_rt")
	if err != nil { t.Fatal(err) }
	if tok.AccessToken != "new_at" { t.Error("wrong token") }
}

func TestRefreshToken_Empty(t *testing.T) {
	_, err := New("id", "s", "u").RefreshToken(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidToken) { t.Errorf("err = %v", err) }
}

func TestGetUserInfo_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-acs-dingtalk-access-token") != "dt_tok" { w.WriteHeader(401); return }
		json.NewEncoder(w).Encode(userResp{Nick: "李四", OpenId: "dt_open", UnionId: "dt_union", Email: "l@e.com", AvatarUrl: "https://a/2.jpg"})
	}))
	defer srv.Close()
	info, err := New("id", "s", "u", WithUserInfoURL(srv.URL)).GetUserInfo(t.Context(), "dt_tok")
	if err != nil { t.Fatal(err) }
	if info.OpenID != "dt_open" || info.Name != "李四" { t.Errorf("info = %+v", info) }
	if info.UnionID != "dt_union" || info.AvatarURL != "https://a/2.jpg" { t.Errorf("info = %+v", info) }
	if info.Raw == nil { t.Error("Raw nil") }
}

func TestGetUserInfo_Unauthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	_, err := New("id", "s", "u", WithUserInfoURL(srv.URL)).GetUserInfo(t.Context(), "bad")
	if !errors.Is(err, socialauth.ErrTokenExpired) { t.Errorf("err = %v", err) }
}

func TestGetUserInfo_Empty(t *testing.T) {
	_, err := New("id", "s", "u").GetUserInfo(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidToken) { t.Errorf("err = %v", err) }
}

func TestGetUserInfo_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(userResp{Code: "forbidden", Message: "no permission"})
	}))
	defer srv.Close()
	_, err := New("id", "s", "u", WithUserInfoURL(srv.URL)).GetUserInfo(t.Context(), "tok")
	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) { t.Fatalf("err type = %T", err) }
}

func TestConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tokenResp{AccessToken: "at", ExpireIn: 3600})
	}))
	defer srv.Close()
	c := New("id", "s", "u", WithTokenURL(srv.URL))
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for range 50 {
		wg.Go(func() {
			if _, err := c.ExchangeToken(t.Context(), "c"); err != nil { errs <- err }
		})
	}
	wg.Wait(); close(errs)
	for err := range errs { t.Error(err) }
}

func TestOptions_Nil(t *testing.T) {
	c := New("id", "s", "u", WithHTTPClient(nil), WithLogger(nil), WithTimeout(0),
		WithAuthorizeURL(""), WithTokenURL(""), WithUserInfoURL(""))
	if c.authorizeURL != defaultAuthorizeURL { t.Error("should keep defaults") }
}

var _ socialauth.Provider = (*Client)(nil)
