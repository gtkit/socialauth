# socialauth

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go)](https://go.dev)

Go 社交登录库，统一 Provider 接口，支持飞书、企业微信、钉钉、微信开放平台。

提供 `Login` 一键登录函数——一次调用完成 code→token→用户信息→业务回调 的完整流程。

## 安装

```bash
go get github.com/gtkit/socialauth
```

## 支持的平台

| 平台 | 包名 | Token 刷新 | 适用场景 |
|------|------|-----------|---------|
| 飞书 | `feishu` | ✅ | Web 扫码 / 飞书内免登 |
| 企业微信 | `wechatwork` | ❌ | Web 扫码 / 企微内免登 |
| 钉钉 | `dingtalk` | ✅ | Web 扫码 / 钉钉内免登 |
| 微信 | `wechat` | ✅ (30天) | **App 登录** / Web 扫码 |

## 一键登录（推荐用法）

每个平台都提供 `Login` 便捷函数，将完整流程封装成**一次调用**：

```
Login(ctx, client, code, callback)
  │
  ├── ① ExchangeToken(code)    ← socialauth 自动完成
  ├── ② GetUserInfo(token)     ← socialauth 自动完成
  └── ③ callback(user, token)  ← 你的业务逻辑（查库、建号、签发 JWT）
```

### 微信 App 登录

```go
client := wechat.New("wx_appid", "wx_secret", "")

result, err := wechat.Login(ctx, client, code,
    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
        // user.OpenID  — 微信用户在当前应用的唯一标识
        // user.UnionID — 微信用户在开放平台下的唯一标识（跨应用）
        // user.Name    — 微信昵称
        // user.AvatarURL — 微信头像

        // ① 查库、建号
        dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
        dbUser.Nickname = user.Name
        dbUser.Avatar = user.AvatarURL
        db.Save(dbUser)

        // ② 签发 JWT
        jwt := issueJWT(dbUser.ID)

        // ③ 持久化 refresh_token（有效期 30 天）
        saveRefreshToken(dbUser.ID, token.RefreshToken)

        return gin.H{"user_id": dbUser.ID, "token": jwt, "is_new": isNew}, nil
    },
)
// result.UserInfo — 微信用户信息
// result.Token    — OAuth2 令牌（含 refresh_token）
// result.Data     — 你的回调返回值（JWT 等）
```

### 飞书登录

```go
client := feishu.New("cli_xxx", "secret", "https://example.com/cb")

result, err := feishu.Login(ctx, client, code,
    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
        // user.OpenID, user.UnionID, user.Name, user.Email, user.Mobile
        dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
        return gin.H{"jwt": issueJWT(dbUser.ID), "is_new": isNew}, nil
    },
)
```

### 企业微信登录

```go
client := wechatwork.New("corp_id", "secret", "agent_id", "https://example.com/cb")

result, err := wechatwork.Login(ctx, client, code,
    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
        // user.UserID — 企业微信 userid（企业内唯一）
        // user.Name, user.Email, user.Mobile（需要用户授权敏感字段）
        dbUser, isNew := findOrCreateByWorkID(user.UserID)
        return gin.H{"jwt": issueJWT(dbUser.ID)}, nil
    },
)
```

### 钉钉登录

```go
client := dingtalk.New("app_key", "secret", "https://example.com/cb")

result, err := dingtalk.Login(ctx, client, code,
    func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
        // user.OpenID, user.UnionID, user.Name, user.Email, user.Mobile
        dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
        return gin.H{"jwt": issueJWT(dbUser.ID)}, nil
    },
)
```

### 只获取用户信息（不执行业务回调）

```go
// 传 nil 跳过业务回调，只拿 token 和 userinfo
result, err := feishu.Login(ctx, client, code, nil)
fmt.Println(result.UserInfo.Name)   // 用户姓名
fmt.Println(result.Token.ExpiresIn) // token 有效期
```

## 微信 App 登录完整流程

```
┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
│  用户手机  │     │  你的 App │     │ 你的后端  │     │ 微信服务器 │
└────┬─────┘     └────┬─────┘     └────┬─────┘     └────┬─────┘
     │  点击微信登录   │                │                │
     │ ──────────────>│  调用微信SDK    │                │
     │                │ ──────────────────────────────> │
     │  拉起微信授权   │                │                │
     │ <──────────────────────────────────────────────  │
     │  确认授权       │                │                │
     │ ──────────────────────────────────────────────> │
     │                │  SDK回调 code   │                │
     │                │ <────────────────────────────── │
     │                │                │                │
     │                │  POST /login   │                │
     │                │  {code:"xxx"}  │                │
     │                │ ──────────────>│                │
     │                │                │                │
     │                │                │ wechat.Login() │
     │                │                │ ┌────────────┐ │
     │                │                │ │①换token    │──>
     │                │                │ │②取用户信息  │──>
     │                │                │ │③你的回调    │ │
     │                │                │ │ 查库/建号   │ │
     │                │                │ │ 签发JWT    │ │
     │                │                │ └────────────┘ │
     │                │                │                │
     │                │  {jwt, user}   │                │
     │                │ <──────────────│                │
     │  登录成功       │                │                │
     │ <──────────────│                │                │
```

**客户端（App 端）只需要做一件事**：集成微信 SDK，拿到 `code`，发给后端。

**后端只需要一行代码**：`wechat.Login(ctx, client, code, callback)` — 换 token、取用户信息、执行业务逻辑全部搞定。

## Gin 集成示例

```go
func WechatLoginHandler(c *gin.Context) {
    code := c.Query("code")

    result, err := wechat.Login(c.Request.Context(), wxClient, code,
        func(ctx context.Context, user *socialauth.UserInfo, token *socialauth.Token) (any, error) {
            dbUser, isNew := findOrCreateUser(user.OpenID, user.UnionID)
            dbUser.Nickname = user.Name
            dbUser.Avatar = user.AvatarURL
            db.Save(dbUser)

            jwt := issueJWT(dbUser.ID)
            saveRefreshToken(dbUser.ID, token.RefreshToken)

            return gin.H{
                "user_id": dbUser.ID,
                "token":   jwt,
                "is_new":  isNew,
            }, nil
        },
    )
    if err != nil {
        c.JSON(400, gin.H{"error": err.Error()})
        return
    }

    c.JSON(200, result.Data)
}
```

## 错误处理

```go
result, err := wechat.Login(ctx, client, code, callback)
switch {
case errors.Is(err, socialauth.ErrInvalidCode):         // code 为空
case errors.Is(err, socialauth.ErrTokenExpired):          // token 过期
case errors.Is(err, socialauth.ErrProviderError):         // 平台返回业务错误
    var pe *socialauth.ProviderError
    errors.As(err, &pe)
    log.Printf("[%s] %s: %s", pe.Provider, pe.Code, pe.Description)
case errors.Is(err, socialauth.ErrNetworkError):          // 网络失败
case err != nil:                                          // 业务回调出错（如数据库异常）
    log.Printf("业务错误: %v", err)
}
```

## 低层 API（分步调用）

如果你需要更细粒度的控制，可以跳过 `Login`，直接调用底层方法：

```go
// 飞书/钉钉：标准流程
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken)

// 微信：需要拼接 openid
token, _ := client.ExchangeToken(ctx, code)
openID := wechat.TokenOpenID(token)
user, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+openID)

// 企业微信：需要拼接 token|code
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+token.Scope)

// Token 刷新
newToken, _ := client.RefreshToken(ctx, token.RefreshToken)

// 扫码登录 URL
authURL := client.AuthURL("csrf_state", nil)
qrURL := client.QRCodeURL("csrf_state", nil) // 内嵌二维码 SDK 的 goto 参数
```

## 目录结构

```
socialauth/
├── go.mod
├── provider.go             # Provider 接口 + Token/UserInfo 类型
├── login.go                # Login 通用编排函数 + LoginFunc/LoginResult
├── login_test.go           # Login 通用测试
├── errors.go               # sentinel errors + ProviderError
├── feishu/
│   ├── feishu.go           # Client + Option + AuthURL/QRCodeURL
│   ├── login.go            # feishu.Login 便捷函数
│   └── feishu_test.go
├── wechatwork/
│   ├── wechatwork.go       # Client（含 access_token 自动缓存）
│   ├── login.go            # wechatwork.Login（自动拼接 token|code）
│   └── wechatwork_test.go
├── dingtalk/
│   ├── dingtalk.go         # Client
│   ├── login.go            # dingtalk.Login 便捷函数
│   └── dingtalk_test.go
├── wechat/
│   ├── wechat.go           # Client + TokenOpenID/TokenUnionID
│   ├── login.go            # wechat.Login（自动拼接 openid，退化处理）
│   ├── login_test.go       # Login 流程专项测试
│   └── wechat_test.go
└── README.md
```

## 依赖

- [github.com/gtkit/httpc](https://github.com/gtkit/httpc) — 公共 HTTP 客户端

## License

MIT
