package wechat

import (
	"context"

	"github.com/gtkit/socialauth"
)

// Login 执行微信的完整登录流程：code 换 token → 获取用户信息 → 执行业务回调。
//
// 这是微信专用的登录便捷函数，**自动处理了微信特有的 openid 传递问题**。
//
// 微信的特殊之处:
//   - ExchangeToken 的响应中已包含 openid 和 unionid
//   - GetUserInfo 需要同时传 access_token 和 openid（格式为 "token|openid"）
//   - 此函数自动从 Token 中提取 openid 并拼接，调用方无需关心
//
// 如果你只需要 openid/unionid 做身份关联（不需要昵称头像），
// 可以在 fn 回调中直接使用 user 参数——即使 GetUserInfo 失败，
// Login 也会从 Token 中构造一个包含 openid+unionid 的 UserInfo 返回。
//
// 参数说明:
//   - ctx: 请求上下文
//   - client: 微信 OAuth2 客户端实例（通过 [New] 创建）
//   - code: 微信授权码（App 端来自 SDK 回调，Web 端来自 redirect_uri 参数）
//   - fn: 业务回调函数，处理用户关联和凭证签发（传 nil 则跳过）
//
// 完整示例（App 端微信登录）:
//
//	client := wechat.New("wx_appid", "wx_secret", "")
//
//	result, err := wechat.Login(ctx, client, code,
//	    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
//	        // user.OpenID    — 微信用户在当前应用的唯一标识
//	        // user.UnionID   — 微信用户在开放平台下的唯一标识（跨应用）
//	        // user.Name      — 微信昵称
//	        // user.AvatarURL — 微信头像 URL
//	        // user.Raw       — 原始响应（包含 sex, province, city 等）
//
//	        // 查库：用 unionid 做跨应用用户关联，openid 做应用内标识
//	        dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
//	        dbUser.Nickname = user.Name
//	        dbUser.Avatar = user.AvatarURL
//	        db.Save(dbUser)
//
//	        // 签发 JWT
//	        jwt := issueJWT(dbUser.ID)
//
//	        // 持久化 refresh_token（有效期 30 天），用于后续静默续期
//	        saveRefreshToken(dbUser.ID, token.RefreshToken)
//
//	        return map[string]any{
//	            "user_id": dbUser.ID,
//	            "token":   jwt,
//	            "is_new":  isNew,
//	        }, nil
//	    },
//	)
func Login(ctx context.Context, client *Client, code string, fn socialauth.LoginFunc) (*socialauth.LoginResult, error) {
	// ① 用授权码换取 access_token。
	// 微信的 token 响应中已经包含 openid 和 unionid。
	token, err := client.ExchangeToken(ctx, code)
	if err != nil {
		return nil, err
	}

	// ② 从 Token.Scope 中提取 openid（由 ExchangeToken 自动写入）。
	openID := TokenOpenID(token)
	unionID := TokenUnionID(token)

	// ③ 用 access_token + openid 获取用户详细信息（昵称、头像等）。
	// 微信要求 GetUserInfo 传入 "access_token|openid" 格式。
	var userInfo *socialauth.UserInfo
	if openID != "" {
		userInfo, err = client.GetUserInfo(ctx, token.AccessToken+"|"+openID)
	}

	// 如果 GetUserInfo 失败或 openid 为空，退化为仅包含 openid/unionid 的基础信息。
	// 这保证了即使用户未授权 snsapi_userinfo，Login 流程也不会中断。
	if userInfo == nil {
		userInfo = &socialauth.UserInfo{
			OpenID:  openID,
			UnionID: unionID,
		}
	}

	result := &socialauth.LoginResult{
		UserInfo: userInfo,
		Token:    token,
	}

	// ④ 执行业务回调（查库、建号、签发 JWT）。
	if fn != nil {
		data, err := fn(ctx, userInfo, token)
		if err != nil {
			return nil, err
		}
		result.Data = data
	}

	return result, nil
}
