package socialauth

import "context"

// LoginFunc 是业务回调函数类型。
//
// 在 Login 流程中，当 socialauth 完成 code 换 token 和获取用户信息后，
// 会调用此函数，将控制权交给调用方处理业务逻辑。
//
// 参数说明:
//   - ctx: 请求上下文，可用于控制超时和取消
//   - user: 从第三方平台获取的用户信息（昵称、头像、openid 等）
//   - token: 从第三方平台获取的 OAuth2 令牌（access_token、refresh_token 等）
//
// 返回值说明:
//   - data: 任意业务数据，通常是你签发的 JWT、session 信息、用户对象等，
//     会被原样放入 [LoginResult.Data] 返回给上层
//   - err: 如果业务处理失败（如数据库写入失败），返回 error 终止流程
//
// 典型用法:
//
//	func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
//	    // ① 用 openid/unionid 查数据库，判断是否已注册
//	    dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
//
//	    // ② 更新用户信息（昵称、头像等）
//	    dbUser.Nickname = user.Name
//	    dbUser.Avatar = user.AvatarURL
//	    db.Save(dbUser)
//
//	    // ③ 签发登录凭证
//	    jwt := issueJWT(dbUser.ID)
//
//	    // ④ 返回给前端的数据
//	    return map[string]any{
//	        "user_id": dbUser.ID,
//	        "token":   jwt,
//	        "is_new":  isNew,
//	    }, nil
//	}
type LoginFunc func(ctx context.Context, user *UserInfo, token *Token) (data any, err error)

// LoginResult 是 Login 流程的完整返回结果。
//
// 包含三部分信息:
//   - UserInfo: 第三方平台返回的用户资料（socialauth 负责获取）
//   - Token: 第三方平台返回的 OAuth2 令牌（socialauth 负责获取）
//   - Data: 业务回调函数返回的自定义数据（调用方负责生成）
type LoginResult struct {
	// UserInfo 是从第三方平台获取的标准化用户信息。
	UserInfo *UserInfo `json:"user_info"`

	// Token 是从第三方平台获取的 OAuth2 令牌。
	// 包含 access_token、refresh_token、过期时间等。
	// 调用方可按需持久化 refresh_token 以便后续刷新。
	Token *Token `json:"token"`

	// Data 是 LoginFunc 回调返回的业务数据。
	// 通常包含签发的 JWT、用户 ID、是否新用户等信息。
	// 类型为 any，由调用方自行断言。
	Data any `json:"data,omitempty"`
}

// Login 执行完整的社交登录流程：code 换 token → 获取用户信息 → 执行业务回调。
//
// 这是一个通用的登录编排函数，适用于所有实现了 [Provider] 接口的平台。
// 它将 OAuth2 授权码登录的三个步骤串联成一次调用。
//
// 流程:
//
//	① ExchangeToken: 用授权码(code)向第三方平台换取 access_token
//	② GetUserInfo:   用 access_token 获取用户资料（昵称、头像等）
//	③ LoginFunc:     调用业务回调，执行查库、建号、签发 JWT 等操作
//
// 参数说明:
//   - ctx: 请求上下文
//   - provider: 任意社交登录提供商（feishu/dingtalk/wechat/wechatwork）
//   - code: 第三方平台回调携带的授权码
//   - fn: 业务回调函数，处理用户关联和凭证签发（传 nil 则跳过业务逻辑）
//
// 注意:
//   - 对于微信和企业微信，GetUserInfo 需要特殊的参数拼接，
//     建议使用各子包提供的 Login 便捷函数（如 wechat.Login），
//     它们会自动处理这些差异。
//   - 此通用函数直接将 Token.AccessToken 传给 GetUserInfo，
//     适用于飞书和钉钉等标准 OAuth2 流程的平台。
//
// 示例:
//
//	result, err := socialauth.Login(ctx, feishuClient, code,
//	    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
//	        dbUser := findOrCreateUser(user.OpenID)
//	        return gin.H{"jwt": issueJWT(dbUser.ID)}, nil
//	    },
//	)
//	if err != nil {
//	    // 处理错误（code 无效、网络失败、业务回调出错等）
//	}
//	// result.UserInfo — 用户信息
//	// result.Token    — OAuth2 令牌
//	// result.Data     — 业务回调返回的数据（如 JWT）
func Login(ctx context.Context, provider Provider, code string, fn LoginFunc) (*LoginResult, error) {
	// ① 用授权码换取 access_token。
	token, err := provider.ExchangeToken(ctx, code)
	if err != nil {
		return nil, err
	}

	// ② 用 access_token 获取用户信息。
	userInfo, err := provider.GetUserInfo(ctx, token.AccessToken)
	if err != nil {
		return nil, err
	}

	result := &LoginResult{
		UserInfo: userInfo,
		Token:    token,
	}

	// ③ 如果提供了业务回调函数，执行业务逻辑（查库、建号、签发 JWT）。
	if fn != nil {
		data, err := fn(ctx, userInfo, token)
		if err != nil {
			return nil, err
		}
		result.Data = data
	}

	return result, nil
}
