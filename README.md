# ReviewGuard

轻量级活邀请链接访问控制服务（Go，零外部运行时依赖）。

同一条邀请链接在不同阶段可切换**限制/放行**状态，并集中管理 **Referer 来源拦截**、**IPv4 地区拦截**、**粘性 Cookie** 与 **Umami 来源查看**。

## 入口

| 路径 | 说明 |
| --- | --- |
| `/` | 测试页（显示放行 / 拦截结果与接入代码） |
| `/admin/` | 管理台（邀请放行 / 拦截策略 / Umami 来源） |
| `/sdk.js` | 前端检测 SDK（`window.ReviewGuard`） |
| `GET /v1/decide` | 公开判定接口 |
| `GET /healthz` | 健康检查 |

> 公开演示：[测试页](https://hey-yx.com/review-guard/) · [管理台只读预览（免密码）](https://hey-yx.com/review-guard/admin/?preview=1)

## 界面预览

| 测试页（拦截态 + 动态后缀 `s` + 接入代码） | 管理台 · 邀请放行 |
| :---: | :---: |
| ![测试页](docs/check-demo.png) | ![管理台邀请放行](docs/admin-invites.png) |

**管理台 · 拦截策略（支持高德 / 腾讯可选兜底）**

![管理台拦截策略](docs/admin-policy.png)

## 快速启动

### 方式 1：本地运行

```bash
cp config.example.json config.json
mkdir -p data
# 可选：放入 ip2region_v4.xdb 以启用 IPv4 地区识别
go run . -config ./config.json
```

或直接通过环境变量启动：

```bash
REVIEW_GUARD_LISTEN=127.0.0.1:8090 \
REVIEW_GUARD_DATA_FILE=./data/state.json \
REVIEW_GUARD_ADMIN_TOKEN=replace-with-strong-token \
REVIEW_GUARD_COOKIE_SECRET=replace-with-strong-secret \
go run .
```

### 方式 2：Docker Compose

```bash
cp .env.example .env
# 编辑 .env 设置 REVIEW_GUARD_ADMIN_TOKEN / REVIEW_GUARD_COOKIE_SECRET 等
docker compose up -d --build
```

## 常用环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `REVIEW_GUARD_LISTEN` | 监听地址 | `127.0.0.1:8090` |
| `REVIEW_GUARD_DATA_FILE` | 状态 JSON 文件路径 | `./data/state.json` |
| `REVIEW_GUARD_XDB_PATH` | `ip2region_v4.xdb` 路径（可选） | 空 |
| `REVIEW_GUARD_ADMIN_TOKEN` | 管理台与管理 API 令牌 | 启动时随机生成并打印 |
| `REVIEW_GUARD_COOKIE_SECRET` | Cookie 与动态后缀签名密钥 | 启动时随机生成 |
| `REVIEW_GUARD_COOKIE_NAME` | 粘性 Cookie 名称 | `_ga` |
| `REVIEW_GUARD_SECURE_COOKIES` | 是否为 Cookie 添加 `Secure` | `false` |
| `REVIEW_GUARD_TRUST_PROXY_HEADERS` | 是否信任 `X-Forwarded-For` 等代理头 | `false` |
| `REVIEW_GUARD_ALLOWED_ORIGINS` | 公开判定接口 CORS 白名单，`*` 表示放开 | 空 |
| `REVIEW_GUARD_AMAP_IP_API_KEY` | 高德 IP 定位 Key（可选，离线库未命中或 IPv6 时优先兜底） | 空 |
| `REVIEW_GUARD_TENCENT_IP_API_KEY` | 腾讯位置服务 IP 定位 Key（可选，高德之后次选兜底） | 空 |

> 兼容旧前缀 `LINK_GATE_*` 与 `REVIEW_BLOCK_*`。

## 判定规则与返回码

判定顺序：邀请状态 → 来源（Referer / URL 参数 / 来源 Cookie）→ 地区（IPv4 `ip2region_v4.xdb`）→ 阶段开关 → 动态后缀 `s` / 粘性 Cookie → 放行。

```http
GET /v1/decide?invite=CODE&s=可选短值&ref=可选来源
```

```json
{
  "ok": true,
  "pass": true,
  "code": "allowed",
  "allow": { "oauth": true, "form": true, "registration": true },
  "link_token": "开启动态后缀时返回给前端补充到 ?s="
}
```

常见 `code`：

| `code` | `ok` | `pass` | 含义 |
| --- | :---: | :---: | --- |
| `allowed` | `true` | `true` | 放行 |
| `source_blocked` | `false` | `false` | 命中来源拦截规则或来源 Cookie |
| `region_blocked` | `false` | `false` | 命中屏蔽省/市 |
| `region_unknown` | `false` | `false` | IP 地区未知且开启“未知地区默认拦截” |
| `access_restricted` | `true` | `false` | 邀请处于限制期（未开放） |
| `invite_disabled` | `true` | `false` | 邀请已停用 |
| `invite_not_found` | `true` | `false` | 邀请不存在 |
| `token_invalid` | `true` | `false` | 动态后缀 `s` 无效或已过期 |
| `session_locked` | `true` | `false` | 当前浏览器已有限制态粘性 Cookie |

## 接入方式

### 1. 服务端透传（推荐）

支持完整访客 IPv4 地区识别、上游 `Referer` 与 Cookie 粘性：

```js
const url = new URL("https://your-domain.example/review-guard/v1/decide");
url.searchParams.set("invite", "SITE01");

const res = await fetch(url, {
  headers: {
    "X-Forwarded-For": clientIp,
    "Referer": req.headers.referer || "",
    "Cookie": req.headers.cookie || "",
  },
}).then((r) => r.json());

// 若需保持粘性，请把响应的 Set-Cookie 透传给浏览器
if (res.pass) {
  // 放行
} else {
  // 拦截，原因见 res.code
}
```

### 2. 前端直接引入 SDK

适合静态页或轻量站点；会自动读取跨站 `document.referrer` 并透传 URL 中的 `utm_*` / `from` / `source` / `src` / `channel` / `via` 参数：

```html
<script src="https://your-domain.example/review-guard/sdk.js"></script>
<script>
  const passed = await ReviewGuard.canPass("SITE01");

  // 或使用回调分流：
  await ReviewGuard.guard("SITE01", {
    onPass(res) { /* 放行逻辑 */ },
    onBlock(res) { /* 拦截逻辑：res.code */ },
  });
</script>
```

> 全局对象为 `window.ReviewGuard`，兼容旧别名 `LinkGate`、`ReviewBlock`、`InviteGate`。

## 测试

```bash
go vet ./...
go test ./...
```

## 已知边界

- `ip2region_v4.xdb` 仅支持 **IPv4**；如配置了高德/腾讯 IP 定位 Key，离线库未命中或遇到 IPv6 时会自动按 `高德 → 腾讯` 顺序兜底并做内存缓存（24 小时）。
- 前端跨域直连受浏览器第三方 Cookie 限制，强粘性需求建议走服务端透传。
