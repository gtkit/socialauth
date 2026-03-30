package dingtalk

import (
	"context"

	"github.com/gtkit/socialauth"
)

// Login 执行钉钉的完整登录流程：code 换 token → 获取用户信息 → 执行业务回调。
//
// 这是对 [socialauth.Login] 的钉钉专用封装。钉钉遵循基本标准的 OAuth2 流程，
// 此函数与通用版本行为一致，提供此方法是为了保持四个平台 API 的对称性。
//
// 注意: 钉钉的 GetUserInfo 使用自定义 header（x-acs-dingtalk-access-token）
// 而非标准 Bearer token，但这已在 Client 内部处理，调用方无需关心。
//
// 参数说明:
//   - ctx: 请求上下文
//   - client: 钉钉 OAuth2 客户端实例（通过 [New] 创建）
//   - code: 钉钉授权回调携带的授权码
//   - fn: 业务回调函数，处理用户关联和凭证签发（传 nil 则跳过）
//
// 完整示例:
//
//	client := dingtalk.New("app_key", "secret", "https://example.com/cb")
//
//	result, err := dingtalk.Login(ctx, client, code,
//	    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
//	        // user.OpenID  — 钉钉用户的 openId
//	        // user.UnionID — 钉钉用户的 unionId
//	        // user.Name    — 用户昵称（nick）
//	        // user.Email   — 用户邮箱
//	        // user.Mobile  — 用户手机号
//
//	        dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
//	        jwt := issueJWT(dbUser.ID)
//	        return map[string]any{"jwt": jwt, "is_new": isNew}, nil
//	    },
//	)
func Login(ctx context.Context, client *Client, code string, fn socialauth.LoginFunc) (*socialauth.LoginResult, error) {
	// 钉钉是基本标准 OAuth2，直接委托给通用 Login。
	return socialauth.Login(ctx, client, code, fn)
}
