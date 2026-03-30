package wechat

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gtkit/socialauth"
)

// setupLoginServer 创建一个模拟微信 token + userinfo 两个接口的测试服务器。
func setupLoginServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	// 模拟 /sns/oauth2/access_token 接口。
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{
			AccessToken:  "login_at",
			ExpiresIn:    7200,
			RefreshToken: "login_rt",
			OpenID:       "login_oid",
			UnionID:      "login_uid",
			Scope:        "snsapi_userinfo",
		})
	})

	// 模拟 /sns/userinfo 接口。
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("access_token") != "login_at" || q.Get("openid") != "login_oid" {
			json.NewEncoder(w).Encode(wxUserInfoResp{ErrCode: 40003, ErrMsg: "invalid"})
			return
		}
		json.NewEncoder(w).Encode(wxUserInfoResp{
			OpenID:     "login_oid",
			Nickname:   "测试用户",
			HeadImgURL: "https://wx.qlogo.cn/test.jpg",
			UnionID:    "login_uid",
			Sex:        1,
			Province:   "北京",
		})
	})

	return httptest.NewServer(mux)
}

// --- Login 完整流程 ---

func TestLogin_FullFlow(t *testing.T) {
	srv := setupLoginServer(t)
	defer srv.Close()

	client := New("id", "secret", "",
		WithTokenURL(srv.URL+"/token"),
		WithUserInfoURL(srv.URL+"/userinfo"),
	)

	callbackCalled := false
	result, err := Login(t.Context(), client, "test_code",
		func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
			callbackCalled = true

			// 验证用户信息正确传递。
			if user.OpenID != "login_oid" {
				t.Errorf("user.OpenID = %q", user.OpenID)
			}
			if user.Name != "测试用户" {
				t.Errorf("user.Name = %q", user.Name)
			}
			if user.UnionID != "login_uid" {
				t.Errorf("user.UnionID = %q", user.UnionID)
			}
			if user.AvatarURL != "https://wx.qlogo.cn/test.jpg" {
				t.Errorf("user.AvatarURL = %q", user.AvatarURL)
			}

			// 验证 token 信息。
			if token.AccessToken != "login_at" {
				t.Errorf("token.AccessToken = %q", token.AccessToken)
			}
			if token.RefreshToken != "login_rt" {
				t.Errorf("token.RefreshToken = %q", token.RefreshToken)
			}

			// 模拟业务逻辑：查库 + 签发 JWT。
			return map[string]any{
				"user_id": 42,
				"jwt":     "eyJhbGciOiJIUzI1NiJ9.test",
				"is_new":  true,
			}, nil
		},
	)

	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if !callbackCalled {
		t.Error("callback not called")
	}
	if result.UserInfo.OpenID != "login_oid" {
		t.Error("result.UserInfo wrong")
	}
	if result.Token.RefreshToken != "login_rt" {
		t.Error("result.Token wrong")
	}

	data, ok := result.Data.(map[string]any)
	if !ok {
		t.Fatalf("Data type = %T", result.Data)
	}
	if data["jwt"] != "eyJhbGciOiJIUzI1NiJ9.test" {
		t.Errorf("jwt = %v", data["jwt"])
	}
}

// --- Login 无回调 ---

func TestLogin_NilCallback(t *testing.T) {
	srv := setupLoginServer(t)
	defer srv.Close()

	client := New("id", "secret", "",
		WithTokenURL(srv.URL+"/token"),
		WithUserInfoURL(srv.URL+"/userinfo"),
	)

	result, err := Login(t.Context(), client, "code", nil)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if result.Data != nil {
		t.Errorf("Data = %v, want nil", result.Data)
	}
	if result.UserInfo.Name != "测试用户" {
		t.Errorf("Name = %q", result.UserInfo.Name)
	}
}

// --- Login: ExchangeToken 失败 ---

func TestLogin_ExchangeTokenError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{ErrCode: 40029, ErrMsg: "invalid code"})
	}))
	defer srv.Close()

	client := New("id", "secret", "", WithTokenURL(srv.URL))
	_, err := Login(t.Context(), client, "bad", nil)
	if !errors.Is(err, socialauth.ErrProviderError) {
		t.Errorf("err = %v", err)
	}
}

// --- Login: GetUserInfo 失败 → 退化为基础信息 ---

func TestLogin_UserInfoFails_Fallback(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wxTokenResp{
			AccessToken: "at", OpenID: "oid", UnionID: "uid",
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		// userinfo 接口返回错误。
		json.NewEncoder(w).Encode(wxUserInfoResp{ErrCode: 42001, ErrMsg: "token expired"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := New("id", "secret", "",
		WithTokenURL(srv.URL+"/token"),
		WithUserInfoURL(srv.URL+"/userinfo"),
	)

	// 即使 GetUserInfo 失败，Login 也应该成功，退化为只有 openid/unionid。
	result, err := Login(t.Context(), client, "code", nil)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if result.UserInfo.OpenID != "oid" {
		t.Errorf("OpenID = %q", result.UserInfo.OpenID)
	}
	if result.UserInfo.UnionID != "uid" {
		t.Errorf("UnionID = %q", result.UserInfo.UnionID)
	}
	// 昵称应为空（因为 userinfo 失败了）。
	if result.UserInfo.Name != "" {
		t.Errorf("Name should be empty, got %q", result.UserInfo.Name)
	}
}

// --- Login: 业务回调出错 ---

func TestLogin_CallbackError(t *testing.T) {
	srv := setupLoginServer(t)
	defer srv.Close()

	client := New("id", "secret", "",
		WithTokenURL(srv.URL+"/token"),
		WithUserInfoURL(srv.URL+"/userinfo"),
	)

	bizErr := errors.New("db write failed")
	_, err := Login(t.Context(), client, "code",
		func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
			return nil, bizErr
		},
	)
	if !errors.Is(err, bizErr) {
		t.Errorf("err = %v, want bizErr", err)
	}
}
