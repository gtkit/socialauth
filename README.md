# socialauth

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go)](https://go.dev)

Go 社交登录库，统一 Provider 接口，支持飞书、企业微信、钉钉、微信开放平台扫码/App 登录。

## 安装

```bash
go get github.com/gtkit/socialauth
```

## 支持的平台

| 平台 | 包名 | OAuth2 标准 | Token 刷新 | 适用场景 |
|------|------|------------|-----------|---------|
| 飞书 | `feishu` | ✅ 标准 v2 | ✅ | Web 扫码 / 飞书内免登 |
| 企业微信 | `wechatwork` | ⚠️ 非标准 | ❌ | Web 扫码 / 企微内免登 |
| 钉钉 | `dingtalk` | ✅ 基本标准 | ✅ | Web 扫码 / 钉钉内免登 |
| **微信** | **`wechat`** | **✅ 标准** | **✅ (30天)** | **App 登录 / Web 扫码** |

## 快速开始

### 微信 App 登录（完整流程）

微信 App 登录分为**客户端**和**服务端**两部分，socialauth 负责服务端。

#### 整体流程图

```
┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
│  用户手机  │     │  你的 App │     │ 你的后端  │     │ 微信服务器 │
└────┬─────┘     └────┬─────┘     └────┬─────┘     └────┬─────┘
     │  点击微信登录   │                │                │
     │ ──────────────>│                │                │
     │                │  调用微信SDK    │                │
     │                │  SendAuth      │                │
     │                │ ──────────────────────────────> │
     │  拉起微信App    │                │                │
     │ <──────────────────────────────────────────────  │
     │  用户确认授权   │                │                │
     │ ──────────────────────────────────────────────> │
     │                │  回调返回 code  │                │
     │                │ <────────────────────────────── │
     │                │                │                │
     │                │  POST /login   │                │
     │                │  {code: "xxx"} │                │
     │                │ ──────────────>│                │
     │                │                │  ExchangeToken │
     │                │                │  (code换token) │
     │                │                │ ──────────────>│
     │                │                │  access_token  │
     │                │                │  openid+unionid│
     │                │                │ <──────────────│
     │                │                │                │
     │                │                │  GetUserInfo   │
     │                │                │  (获取用户信息) │
     │                │                │ ──────────────>│
     │                │                │  nickname,头像 │
     │                │                │ <──────────────│
     │                │                │                │
     │                │  返回登录结果   │                │
     │                │  {user, jwt}   │                │
     │                │ <──────────────│                │
     │  登录成功       │                │                │
     │ <──────────────│                │                │
```

#### 1. 客户端（App 端 — 不在 socialauth 职责内）

iOS/Android/鸿蒙 集成微信开放平台 SDK：

```swift
// iOS 示例
let req = SendAuthReq()
req.scope = "snsapi_userinfo"
req.state = "random_state"
WXApi.send(req)

// 在回调中获取 code，发送给后端
func onResp(_ resp: SendAuthResp) {
    let code = resp.code
    // POST to your backend: /api/login/wechat?code=xxx
}
```

#### 2. 服务端（socialauth 的职责）

```go
package main

import (
    "context"
    "fmt"
    "github.com/gtkit/socialauth/wechat"
)

func main() {
    client := wechat.New(
        "wx_your_app_id",    // 微信开放平台 AppID
        "your_app_secret",   // 微信开放平台 AppSecret
        "",                  // App 登录不需要 redirectURI
    )

    ctx := context.Background()

    // ① 用 App 传来的 code 换取 token
    token, err := client.ExchangeToken(ctx, code)
    if err != nil {
        // handle error
    }

    // token 响应中已包含 openid 和 unionid（可直接使用，无需调 GetUserInfo）
    openID := wechat.TokenOpenID(token)    // 提取 openid
    unionID := wechat.TokenUnionID(token)  // 提取 unionid
    fmt.Printf("OpenID: %s, UnionID: %s\n", openID, unionID)

    // ② 如需获取昵称、头像等详细信息，调用 GetUserInfo
    // 注意：传入格式为 "access_token|openid"
    userInfo, err := client.GetUserInfo(ctx, token.AccessToken+"|"+openID)
    if err != nil {
        // handle error
    }

    fmt.Printf("昵称: %s, 头像: %s\n", userInfo.Name, userInfo.AvatarURL)
    // userInfo.Raw 包含完整原始字段（sex, province, city 等）

    // ③ 用 openid/unionid 关联你的用户体系，签发 session/JWT
}
```

#### 3. Token 刷新（可选）

```go
// access_token 有效期 2 小时，refresh_token 有效期 30 天
newToken, err := client.RefreshToken(ctx, token.RefreshToken)
```

#### 4. 重要提示

- **access_token 换取必须在服务端完成**，禁止将 AppSecret 暴露在客户端
- 同一用户(openid) 1 分钟内 token + userinfo 接口合计不能超过 180 次调用
- code 有效期 10 分钟，且只能使用一次
- 如果只需要 openid/unionid 做身份识别，**不需要调 GetUserInfo**，ExchangeToken 的响应里已经包含了

### 微信网站扫码登录

```go
client := wechat.New("wx_app_id", "secret", "https://example.com/callback")

// 构造扫码登录 URL（页面会展示微信二维码）
authURL := client.AuthURL("csrf_state", nil)
http.Redirect(w, r, authURL, http.StatusFound)

// 用户扫码后微信回调 redirect_uri?code=CODE&state=STATE
// 后续流程与 App 登录完全一致：
token, _ := client.ExchangeToken(ctx, code)
openID := wechat.TokenOpenID(token)
userInfo, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+openID)
```

### 飞书

```go
client := feishu.New("cli_xxx", "secret", "https://example.com/cb")
authURL := client.AuthURL("state", nil)      // 整页跳转
qrURL := client.QRCodeURL("state", nil)      // 内嵌二维码 SDK
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken)
```

### 企业微信

```go
client := wechatwork.New("corp_id", "secret", "agent_id", "https://example.com/cb")
authURL := client.AuthURL("state", nil)
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+token.Scope)
```

### 钉钉

```go
client := dingtalk.New("app_key", "secret", "https://example.com/cb")
authURL := client.AuthURL("state", nil)
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken)
```

### 统一接口

```go
func handleLogin(provider socialauth.Provider, code string) (*socialauth.UserInfo, error) {
    ctx := context.Background()
    token, err := provider.ExchangeToken(ctx, code)
    if err != nil {
        return nil, err
    }
    return provider.GetUserInfo(ctx, token.AccessToken)
}
```

### 错误处理

```go
token, err := client.ExchangeToken(ctx, code)
switch {
case errors.Is(err, socialauth.ErrInvalidCode):      // code 为空
case errors.Is(err, socialauth.ErrInvalidToken):      // token 为空
case errors.Is(err, socialauth.ErrTokenExpired):       // token 过期
case errors.Is(err, socialauth.ErrProviderError):      // 平台返回业务错误
    var pe *socialauth.ProviderError
    errors.As(err, &pe)
    log.Printf("[%s] %s: %s", pe.Provider, pe.Code, pe.Description)
case errors.Is(err, socialauth.ErrNetworkError):       // 网络失败
case errors.Is(err, socialauth.ErrRefreshNotSupported): // 企业微信不支持刷新
}
```

## 目录结构

```
socialauth/
├── go.mod
├── provider.go             # Provider 接口 + Token/UserInfo 类型
├── errors.go               # sentinel errors + ProviderError
├── feishu/                  # 飞书 (Lark)
│   ├── feishu.go
│   └── feishu_test.go
├── wechatwork/              # 企业微信
│   ├── wechatwork.go       # 含 access_token 自动缓存
│   └── wechatwork_test.go
├── dingtalk/                # 钉钉
│   ├── dingtalk.go
│   └── dingtalk_test.go
├── wechat/                  # 微信开放平台（App + 网站）
│   ├── wechat.go           # ExchangeToken 返回 openid+unionid
│   └── wechat_test.go
└── README.md
```

## 四家平台 API 对比

| 特性 | 飞书 | 企业微信 | 钉钉 | 微信 |
|------|------|---------|------|------|
| Token 接口 | POST JSON | GET query | POST JSON | GET query |
| Token 含用户ID | ❌ | ❌ | ❌ | ✅ openid+unionid |
| UserInfo 认证 | Bearer header | URL query | 自定义 header | URL query |
| 错误格式 | `{error, error_description}` | `{errcode, errmsg}` | `{code, message}` | `{errcode, errmsg}` |
| JSON 命名 | snake_case | 混合 | camelCase | snake_case |
| Refresh 支持 | ✅ | ❌ | ✅ | ✅ (30天) |
| Token 需缓存 | ❌ | ✅ (corp token) | ❌ | ❌ |

## 依赖

- [github.com/gtkit/httpc](https://github.com/gtkit/httpc) — 公共 HTTP 客户端

## License

MIT
