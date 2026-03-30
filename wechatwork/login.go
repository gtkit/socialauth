package wechatwork

import (
	"context"

	"github.com/gtkit/socialauth"
)

// Login 执行企业微信的完整登录流程：code 换 token → 获取用户信息 → 执行业务回调。
//
// 这是企业微信专用的登录便捷函数，**自动处理了企业微信特有的非标准 OAuth2 流程**。
//
// 企业微信的特殊之处:
//   - ExchangeToken 内部会先获取 corp access_token（自动缓存），
//     然后将用户授权码 code 存入 Token.Scope
//   - GetUserInfo 需要同时传 access_token 和 code（格式为 "token|code"）
//   - 此函数自动从 Token 中拼接这两个参数，调用方无需关心
//   - 如果用户授权了敏感字段，会自动调用 getuserdetail 获取详细信息
//
// 参数说明:
//   - ctx: 请求上下文
//   - client: 企业微信 OAuth2 客户端实例（通过 [New] 创建）
//   - code: 企业微信授权回调携带的授权码
//   - fn: 业务回调函数，处理用户关联和凭证签发（传 nil 则跳过）
//
// 完整示例:
//
//	client := wechatwork.New("corp_id", "secret", "agent_id", "https://example.com/cb")
//
//	result, err := wechatwork.Login(ctx, client, code,
//	    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
//	        // user.UserID   — 企业微信的 userid（企业内唯一）
//	        // user.OpenID   — 企业微信的 OpenId（PascalCase，注意大小写）
//	        // user.Name     — 用户姓名（需要用户授权敏感字段）
//	        // user.Email    — 用户邮箱（需要用户授权敏感字段）
//	        // user.Mobile   — 用户手机号（需要用户授权敏感字段）
//	        // user.AvatarURL — 用户头像（需要用户授权敏感字段）
//
//	        dbUser, isNew := findOrCreateByWorkID(user.UserID)
//	        jwt := issueJWT(dbUser.ID)
//	        return map[string]any{"jwt": jwt, "is_new": isNew}, nil
//	    },
//	)
func Login(ctx context.Context, client *Client, code string, fn socialauth.LoginFunc) (*socialauth.LoginResult, error) {
	// ① 获取 corp access_token 并携带用户授权码。
	// ExchangeToken 内部自动缓存 corp token（2小时 TTL），
	// 用户授权码 code 被存入 Token.Scope 供后续使用。
	token, err := client.ExchangeToken(ctx, code)
	if err != nil {
		return nil, err
	}

	// ② 用 "access_token|code" 格式获取用户身份信息。
	// 企业微信要求同时传 corp token 和用户授权码。
	userInfo, err := client.GetUserInfo(ctx, token.AccessToken+"|"+token.Scope)
	if err != nil {
		return nil, err
	}

	result := &socialauth.LoginResult{
		UserInfo: userInfo,
		Token:    token,
	}

	// ③ 执行业务回调（查库、建号、签发 JWT）。
	if fn != nil {
		data, err := fn(ctx, userInfo, token)
		if err != nil {
			return nil, err
		}
		result.Data = data
	}

	return result, nil
}
