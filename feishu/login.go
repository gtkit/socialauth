package feishu

import (
	"context"

	"github.com/gtkit/socialauth"
)

// Login 执行飞书的完整登录流程：code 换 token → 获取用户信息 → 执行业务回调。
//
// 这是对 [socialauth.Login] 的飞书专用封装。飞书遵循标准 OAuth2 流程，
// 此函数与通用版本行为一致，提供此方法是为了保持四个平台 API 的对称性。
//
// 参数说明:
//   - ctx: 请求上下文
//   - client: 飞书 OAuth2 客户端实例（通过 [New] 创建）
//   - code: 飞书授权回调携带的授权码（来自扫码登录或飞书内免登）
//   - fn: 业务回调函数，处理用户关联和凭证签发（传 nil 则跳过）
//
// 完整示例:
//
//	client := feishu.New("cli_xxx", "secret", "https://example.com/cb")
//
//	result, err := feishu.Login(ctx, client, code,
//	    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
//	        // user.OpenID  — 飞书用户的唯一标识
//	        // user.UnionID — 跨应用的用户标识
//	        // user.Name    — 用户姓名
//	        // user.Email   — 用户邮箱（需要权限）
//	        // user.Mobile  — 用户手机号（需要权限）
//
//	        // 查库、建号
//	        dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
//	        dbUser.Name = user.Name
//	        dbUser.Avatar = user.AvatarURL
//	        db.Save(dbUser)
//
//	        // 签发 JWT
//	        jwt := issueJWT(dbUser.ID)
//
//	        return map[string]any{
//	            "user_id": dbUser.ID,
//	            "token":   jwt,
//	            "is_new":  isNew,
//	        }, nil
//	    },
//	)
func Login(ctx context.Context, client *Client, code string, fn socialauth.LoginFunc) (*socialauth.LoginResult, error) {
	// 飞书是标准 OAuth2，直接委托给通用 Login 即可。
	return socialauth.Login(ctx, client, code, fn)
}
