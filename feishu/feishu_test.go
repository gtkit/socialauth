package feishu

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
	if New("id", "s", "u").Name() != "feishu" { t.Error("wrong name") }
}

func TestAuthURL(t *testing.T) {
	c := New("cli_x", "s", "https://example.com/cb")
	u := c.AuthURL("st", nil)
	for _, want := range []string{"client_id=cli_x", "state=st", "response_type=code"} {
		if !strings.Contains(u, want) { t.Errorf("missing %q in %s", want, u) }
	}
}

func TestQRCodeURL_EqualsAuthURL(t *testing.T) {
	c := New("id", "s", "u")
	if c.AuthURL("s", nil) != c.QRCodeURL("s", nil) { t.Error("should be equal") }
}

func TestExchangeToken_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tokenResp{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 7200, RefreshToken: "rt"})
	}))
	defer srv.Close()
	c := New("id", "s", "u", WithTokenURL(srv.URL))
	tok, err := c.ExchangeToken(t.Context(), "code")
	if err != nil { t.Fatal(err) }
	if tok.AccessToken != "at" || tok.RefreshToken != "rt" { t.Errorf("token = %+v", tok) }
}

func TestExchangeToken_EmptyCode(t *testing.T) {
	_, err := New("id", "s", "u").ExchangeToken(t.Context(), "")
	if !errors.Is(err, socialauth.ErrInvalidCode) { t.Errorf("err = %v", err) }
}

func TestExchangeToken_ProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(tokenResp{Error: "invalid_grant", ErrorDescription: "expired"})
	}))
	defer srv.Close()
	_, err := New("id", "s", "u", WithTokenURL(srv.URL)).ExchangeToken(t.Context(), "bad")
	var pe *socialauth.ProviderError
	if !errors.As(err, &pe) || pe.Code != "invalid_grant" { t.Errorf("err = %v", err) }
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
		json.NewEncoder(w).Encode(tokenResp{AccessToken: "new_at", RefreshToken: "new_rt", ExpiresIn: 7200})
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
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(401); return
		}
		json.NewEncoder(w).Encode(userResp{Sub: "ou_1", Name: "张三", Email: "z@e.com", OpenID: "ou_1", UnionID: "un_1"})
	}))
	defer srv.Close()
	info, err := New("id", "s", "u", WithUserInfoURL(srv.URL)).GetUserInfo(t.Context(), "tok")
	if err != nil { t.Fatal(err) }
	if info.OpenID != "ou_1" || info.Name != "张三" { t.Errorf("info = %+v", info) }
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

func TestConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tokenResp{AccessToken: "at", ExpiresIn: 3600})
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
