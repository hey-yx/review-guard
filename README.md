# ReviewGuard

轻量级**多应用**动态渠道链接访问控制服务（Go，零外部运行时依赖）。

按**应用（App）**隔离管理渠道链接、业务入口域名（`base_url`）、**强类型扩展字段与条件判定**、**策略继承与按应用覆盖**、**Referer / IPv4 地区拦截**、**粘性 Cookie** 与 **Umami 来源查看**。

## 核心能力

- **多应用切换**：单管理员令牌管理多个站点/应用，不同应用下允许**同名渠道码**（存储键 `app_id:code`，接口参数兼容 `invite`），粘性 Cookie 与动态后缀 `s` 按应用隔离。
- **业务入口域名（`base_url`）**：每个应用可配置默认入口地址（如 `https://llmprices.cn`、`https://hey-yx.com/xinyuan`），管理台「复制链接 / 测试」直接生成真实业务渠道链接。
- **策略继承 + 按应用覆盖**：IP 定位 Key 与 Umami 凭据全局共享；各应用可针对动态后缀、Cookie 时长、屏蔽来源、屏蔽地区等逐项勾选「覆盖」，未勾选自动继承全局默认。
- **可扩展字段与条件判定**：按应用定义 `number` / `string` / `bool` 字段、默认值与可选判断条件（`>=`、`>`、`<=`、`<`、`==`、`!=`、`contains`）。渠道列表自动生成对应列并按类型渲染控件（数字框 / 文本框 / 开关），支持行内编辑；判定接口返回强类型 `values` 并保留兼容字符串 `params`。
- **应用 Webhook**：渠道保存后按应用发送带 HMAC 签名的 `invite.saved` 事件，可用于触发业务端专属 APK 构建、缓存刷新或制品同步。
- **作为业务端唯一真源**：`account-oauth-hub` 收到 `?invite=CODE`（或应用自定义 `link_param`）后直接向 ReviewGuard 查询（本地无记录也能即时生效），旧渠道管理页已收起，统一在 ReviewGuard 管理台维护。

## 入口

| 路径 | 说明 |
| --- | --- |
| `/` | 测试页（显示放行 / 拦截结果与接入代码） |
| `/admin/` | 管理台（渠道链接 / 扩展字段 / 拦截策略 / Umami 来源） |
| `/sdk.js` | 前端检测 SDK（`window.ReviewGuard`） |
| `GET /v1/decide` | 公开判定接口 |
| `GET /healthz` | 健康检查 |

## 界面预览

| 测试页（拦截态 + 动态后缀 `s` + 接入代码） | 管理台 · 渠道链接（比例条 + 行内一键切换） |
| :---: | :---: |
| ![测试页](docs/check-demo.png) | ![管理台渠道链接](docs/admin-invites.png) |

| 管理台 · 拦截策略（黑点掩码 + 问号 Popover） | 管理台 · Umami 来源（占比微条） |
| :---: | :---: |
| ![管理台拦截策略](docs/admin-policy.png) | ![Umami 来源](docs/admin-umami.png) |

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
| `REVIEW_GUARD_AMAP_IP_API_KEY` | 高德 IP 定位 Key（配置后优先于内置离线库，支持 IPv4/IPv6） | 空 |
| `REVIEW_GUARD_TENCENT_IP_API_KEY` | 腾讯位置服务 IP 定位 Key（高德未配置或未命中时次选） | 空 |

> 兼容旧前缀 `LINK_GATE_*` 与 `REVIEW_BLOCK_*`。

## 应用 Webhook

「管理应用」支持为每个应用单独配置 `webhook_url` 与 `webhook_secret`。渠道新增或保存成功后，ReviewGuard 会异步发送 `invite.saved`，并使用配置的密钥对原始请求体计算 `X-RG-Signature: sha256=...`。

签名算法、请求字段、响应与重试语义、幂等要求、Python 接收端示例，以及 `account-oauth-hub` 的 APK 自动构建接法见 [docs/webhooks.md](docs/webhooks.md)。

## 扩展字段使用说明（可选）

扩展字段是**非必要**的，纯粹看业务端需要什么：用不到的应用（如小浣熊）可以一个字段都不建；需要挂附加配置的应用（如 `BuddySpace` 挂 `points` 积分门槛）在「扩展字段」页面定义后，「渠道链接」表格会自动出现对应列并按类型渲染控件。

两种调用方式：

1. **业务端自行读取（推荐，如 `account-oauth-hub`）**
   - 调 `GET /v1/decide?invite=CODE`（**不传**字段查询参数）。
   - 直接读响应里强类型的 `values`（例如 `res.values.points` 为数字 `2000`，未单独填写时自动返回默认值 `495`），在业务侧自行判断并组装提示语。
   - 少一次网络请求，且登录后才拿到的信息（如用户真实积分）不会混进登录前防审核流程。

2. **由 ReviewGuard 代为判断**
   - 仅当**服务端**已经拿到真实值时，再调用 `GET /v1/decide?invite=CODE&points=800`；不满足规则时返回 `pass: false`、`code: "condition_failed"`。
   - **不要**让前端浏览器从 URL 传条件参数给 Guard 判定（访客可自行篡改参数绕过）。

## 粘性 Cookie 是谁下发的？

**Cookie 由 ReviewGuard 生成并签名，是否能稳稳落到浏览器，取决于接入方式：**

- **服务端透传（推荐，`account-oauth-hub` 已实现）**：
  - 访客处于拦截态 / 来源屏蔽 / 无效动态后缀时，ReviewGuard 在 HTTP 响应头返回 `Set-Cookie: _ga=GA1.2...`。
  - 业务端收到后**原样把这条 `Set-Cookie` 转发给浏览器**，浏览器收到的是**第一方 Cookie**（域名为业务站本身，不会被 Safari/Chrome 第三方 Cookie 策略拦截）。
  - 后续同一浏览器再访问时，业务端把浏览器带的 `Cookie` 头透传给 ReviewGuard 即可保持粘性。
- **前端直连 SDK（`<script src=".../sdk.js">`）**：
  - 由 ReviewGuard 直接下发 Cookie，适合静态页或同域部署；跨域场景受浏览器第三方 Cookie 限制，强粘性需求建议走服务端透传。

## 判定规则与返回码

> 完整流程图、返回码全量字段（含 `device_locked` / `permanent_lock`）及「有 App 的网页下载页」场景分析见 [docs/decision-flow.md](docs/decision-flow.md)。

![ReviewGuard 判定流程图](docs/decision-flow.svg)

判定顺序：设备永久锁（仅 `type=app` 且带 `deviceId`）→ 渠道码存在 → 启用开关 → 来源（Referer / URL 参数 / 来源 Cookie / UA 关键词）→ 地区（已配高德 → 腾讯优先，内置 `ip2region_v4.xdb` 低优先级兜底）→ 阶段开关（放行 / 拦截）→ **扩展字段条件校验** → 动态后缀 `s` / 粘性 Cookie → 放行。

```http
GET /v1/decide?app=default&invite=CODE&s=可选短值&ref=可选来源&points=800
```

> `app` 可选（也支持 `a`），不传默认 `default`。只有同时满足「字段配置了判断条件」且「请求传了同名查询参数」时才执行条件校验；未传参数则跳过校验，始终在 `values` 中返回强类型值。

```json
{
  "ok": true,
  "pass": true,
  "code": "allowed",
  "app": "default",
  "link_token": "开启动态后缀时返回给前端补充到 ?s=",
  "params": { "points": "2000" },
  "values": { "points": 2000 },
  "allow": { "oauth": true, "form": true, "registration": true }
}
```

常见 `code`：

| `code` | `ok` | `pass` | 含义 |
| --- | :---: | :---: | :--- |
| `allowed` | `true` | `true` | 放行 |
| `condition_failed` | `true` | `false` | 未满足扩展字段条件（如 `points >= 2000`） |
| `source_blocked` | `false` | `false` | 命中来源拦截规则或来源 Cookie |
| `region_blocked` | `false` | `false` | 命中屏蔽省/市 |
| `region_unknown` | `false` | `false` | IP 地区未知且开启“未知地区默认拦截” |
| `access_restricted` | `true` | `false` | 渠道处于限制期（未开放） |
| `invite_disabled` | `true` | `false` | 渠道已停用（兼容旧数据） |
| `invite_not_found` | `true` | `false` | 渠道码不存在 |
| `token_invalid` | `true` | `false` | 动态后缀 `s` 无效或已过期 |
| `session_locked` | `true` | `false` | 当前浏览器已有限制态粘性 Cookie |

## 管理 API

所有管理接口需携带 `X-Admin-Token: <token>` 或 `Authorization: Bearer <token>`：

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/state` | 读取全局设置（密钥已脱敏）、所有应用与渠道链接 |
| `PUT /api/admin/settings` | 更新全局默认策略、IP 定位 Key 与 Umami 配置 |
| `POST /api/admin/apps` | 新建/更新应用（`id`、`name`、`base_url`、`umami_site`） |
| `PUT /api/admin/apps/fields` | 更新应用扩展字段 Schema（`key`、`label`、`type`、`op`、`default`） |
| `PUT /api/admin/apps/policy` | 更新应用策略覆盖（传 `null` 恢复全部继承） |
| `DELETE /api/admin/apps?id=APP` | 删除非默认应用及其渠道链接 |
| `POST /api/admin/invites` | 新建/更新渠道链接（`app_id`、`code`、`note`、`live`、`params`） |
| `DELETE /api/admin/invites?app=APP&code=CODE` | 删除指定应用下的渠道链接 |
| `GET /api/admin/umami/referers` | 拉取 Umami 来源（支持 `site`、`range`、`limit`、`force=1`） |
| `POST /api/admin/referers/block` | 将来源加入全局或当前应用覆盖的屏蔽规则 |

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
<script src="https://your-domain.example/accounts/guard/sdk.js"></script>
<script>
  // 默认应用（可省略 app）
  const res = await ReviewGuard.check("SITE01");
  console.log(res.pass, res.code, res.values); // values 为强类型扩展字段，如 { points: 2000 }

  // 指定应用与回调分流
  await ReviewGuard.guard("SITE01", {
    app: "xinyuan",
    onPass(r) { /* 放行逻辑 */ },
    onBlock(r) { /* 拦截逻辑：r.code */ },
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

- 如配置了高德/腾讯 IP 定位 Key，会按 `高德 → 腾讯 → 内置 ip2region_v4.xdb` 优先级解析并做内存缓存（成功 24 小时、失败 5 分钟），内置离线库仅支持 **IPv4** 且作为低优先级兜底。
- 前端跨域直连受浏览器第三方 Cookie 限制，强粘性需求建议走服务端透传。
