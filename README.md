# socialauth

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go)](https://go.dev)

Go 社交登录库，统一 Provider 接口，支持飞书、企业微信、钉钉扫码登录。

## 安装

```bash
go get github.com/gtkit/socialauth
```

## 支持的平台

| 平台 | 包名 | OAuth2 标准 | Token 刷新 | 内嵌二维码 |
|------|------|------------|-----------|-----------|
| 飞书 | `feishu` | ✅ 标准 v2 | ✅ | LarkSSOSDKWebQRCode |
| 企业微信 | `wechatwork` | ⚠️ 非标准 | ❌ | wwLogin JS SDK |
| 钉钉 | `dingtalk` | ✅ 基本标准 | ✅ | ddLogin JS SDK |

## 快速开始

### 飞书

```go
client := feishu.New("cli_xxx", "secret", "https://example.com/cb")
authURL := client.AuthURL("csrf_state", nil)
// 用户扫码回调后：
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken)
```

### 企业微信

```go
client := wechatwork.New("corp_id", "secret", "agent_id", "https://example.com/cb")
authURL := client.AuthURL("csrf_state", nil)
// 用户扫码回调后：
token, _ := client.ExchangeToken(ctx, code)
// 企业微信需要传 "accessToken|code" 格式：
user, _ := client.GetUserInfo(ctx, token.AccessToken+"|"+token.Scope)
```

### 钉钉

```go
client := dingtalk.New("app_key", "secret", "https://example.com/cb")
authURL := client.AuthURL("csrf_state", nil)
// 用户扫码回调后：
token, _ := client.ExchangeToken(ctx, code)
user, _ := client.GetUserInfo(ctx, token.AccessToken)
```

### 统一接口使用

```go
func login(provider socialauth.Provider, w http.ResponseWriter, r *http.Request) {
    code := r.URL.Query().Get("code")
    token, err := provider.ExchangeToken(r.Context(), code)
    if err != nil { /* handle */ }
    user, err := provider.GetUserInfo(r.Context(), token.AccessToken)
    // user.OpenID, user.Name, user.Email ...
}
```

### 内嵌二维码（前端）

```html
<!-- 飞书 -->
<script src="https://lf-package-cn.feishucdn.com/obj/feishu-static/lark/passport/qrcode/LarkSSOSDKWebQRCode-1.0.3.js"></script>
<script>
  QRLogin({ id: "container", goto: "{{.QRCodeURL}}", width: "300", height: "300" });
</script>

<!-- 企业微信 -->
<script src="https://wwcdn.weixin.qq.com/node/wework/wwopen/js/wwLogin-1.2.7.js"></script>

<!-- 钉钉 -->
<script src="https://g.alicdn.com/dingding/dinglogin/0.0.5/ddLogin.js"></script>
```

### 错误处理

```go
token, err := client.ExchangeToken(ctx, code)
switch {
case errors.Is(err, socialauth.ErrInvalidCode):     // code 为空
case errors.Is(err, socialauth.ErrProviderError):    // 平台返回错误
case errors.Is(err, socialauth.ErrNetworkError):     // 网络失败
case errors.Is(err, socialauth.ErrRefreshNotSupported): // 企业微信不支持刷新
}
```

## 目录结构

```
socialauth/
├── go.mod
├── provider.go          # Provider 接口 + Token/UserInfo 类型
├── errors.go            # sentinel errors + ProviderError
├── feishu/              # 飞书 (Lark)
│   ├── feishu.go
│   └── feishu_test.go
├── wechatwork/          # 企业微信
│   ├── wechatwork.go    # 含 access_token 自动缓存
│   └── wechatwork_test.go
├── dingtalk/            # 钉钉
│   ├── dingtalk.go
│   └── dingtalk_test.go
└── README.md
```

## 依赖

- [github.com/gtkit/httpc](https://github.com/gtkit/httpc) — 公共 HTTP 客户端

## 企业微信特殊说明

企业微信的 OAuth2 流程与标准不同（顺序是 213 而非 123）：

1. `ExchangeToken(code)` 内部先获取 corp access_token（自动缓存 2 小时），code 存在 `Token.Scope`
2. `GetUserInfo("accessToken|code")` 用 `|` 分隔 token 和 code
3. 如果用户授权了敏感字段，会自动调用 `getuserdetail` 获取详细信息

## License

MIT
