package socialauth

import (
	"context"
	"errors"
	"testing"
)

// mockProvider 是一个用于测试的 Provider 模拟实现。
type mockProvider struct {
	name      string
	token     *Token
	tokenErr  error
	userInfo  *UserInfo
	userErr   error
}

func (m *mockProvider) Name() string                                          { return m.name }
func (m *mockProvider) AuthURL(string, []string) string                       { return "" }
func (m *mockProvider) QRCodeURL(string, []string) string                     { return "" }
func (m *mockProvider) ExchangeToken(_ context.Context, _ string) (*Token, error) {
	return m.token, m.tokenErr
}
func (m *mockProvider) RefreshToken(_ context.Context, _ string) (*Token, error) { return nil, nil }
func (m *mockProvider) GetUserInfo(_ context.Context, _ string) (*UserInfo, error) {
	return m.userInfo, m.userErr
}

// --- Login 成功：完整流程 ---

func TestLogin_Success(t *testing.T) {
	provider := &mockProvider{
		name:  "test",
		token: &Token{AccessToken: "at_123", RefreshToken: "rt_456", ExpiresIn: 7200},
		userInfo: &UserInfo{
			OpenID: "ou_abc", Name: "张三", Email: "z@example.com",
		},
	}

	callbackCalled := false
	result, err := Login(t.Context(), provider, "test_code",
		func(ctx context.Context, user *UserInfo, token *Token) (any, error) {
			callbackCalled = true

			// 验证回调参数正确传递。
			if user.OpenID != "ou_abc" {
				t.Errorf("callback user.OpenID = %q", user.OpenID)
			}
			if token.AccessToken != "at_123" {
				t.Errorf("callback token.AccessToken = %q", token.AccessToken)
			}

			return map[string]string{"jwt": "signed_token"}, nil
		},
	)

	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if !callbackCalled {
		t.Error("callback not called")
	}
	if result.UserInfo.OpenID != "ou_abc" {
		t.Errorf("result.UserInfo.OpenID = %q", result.UserInfo.OpenID)
	}
	if result.Token.AccessToken != "at_123" {
		t.Errorf("result.Token.AccessToken = %q", result.Token.AccessToken)
	}

	data, ok := result.Data.(map[string]string)
	if !ok {
		t.Fatalf("result.Data type = %T", result.Data)
	}
	if data["jwt"] != "signed_token" {
		t.Errorf("result.Data jwt = %q", data["jwt"])
	}
}

// --- Login 成功：fn 为 nil 时跳过业务回调 ---

func TestLogin_NilCallback(t *testing.T) {
	provider := &mockProvider{
		name:     "test",
		token:    &Token{AccessToken: "at"},
		userInfo: &UserInfo{OpenID: "oid"},
	}

	result, err := Login(t.Context(), provider, "code", nil)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if result.Data != nil {
		t.Errorf("Data should be nil when fn is nil, got %v", result.Data)
	}
	if result.UserInfo.OpenID != "oid" {
		t.Errorf("UserInfo.OpenID = %q", result.UserInfo.OpenID)
	}
}

// --- Login 失败：ExchangeToken 出错 ---

func TestLogin_ExchangeTokenError(t *testing.T) {
	provider := &mockProvider{
		name:     "test",
		tokenErr: ErrInvalidCode,
	}

	_, err := Login(t.Context(), provider, "bad_code", nil)
	if !errors.Is(err, ErrInvalidCode) {
		t.Errorf("err = %v, want ErrInvalidCode", err)
	}
}

// --- Login 失败：GetUserInfo 出错 ---

func TestLogin_GetUserInfoError(t *testing.T) {
	provider := &mockProvider{
		name:    "test",
		token:   &Token{AccessToken: "at"},
		userErr: ErrTokenExpired,
	}

	_, err := Login(t.Context(), provider, "code", nil)
	if !errors.Is(err, ErrTokenExpired) {
		t.Errorf("err = %v, want ErrTokenExpired", err)
	}
}

// --- Login 失败：业务回调出错 ---

func TestLogin_CallbackError(t *testing.T) {
	provider := &mockProvider{
		name:     "test",
		token:    &Token{AccessToken: "at"},
		userInfo: &UserInfo{OpenID: "oid"},
	}

	bizErr := errors.New("database connection failed")
	_, err := Login(t.Context(), provider, "code",
		func(ctx context.Context, user *UserInfo, token *Token) (any, error) {
			return nil, bizErr
		},
	)
	if !errors.Is(err, bizErr) {
		t.Errorf("err = %v, want bizErr", err)
	}
}
