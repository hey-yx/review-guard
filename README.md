# ReviewGuard

活邀请链接的访问控制服务，用 Go 编写。它判断访问者是否可放行进入 OAuth 或应被拦下保留普通表单，并集中管理来源、地区、Cookie 和 Umami 来源。

## 目录与入口

- 测试页：`/`（放行显示 Success 页，拦截显示拦截信息，并附带可直接运行的前端检测方法）
- 极简管理台：`/admin/`（邀请放行 / 拦截策略 / Umami 来源）
- 前端检测 SDK：`/sdk.js`（全局对象 `window.ReviewGuard`，兼容旧别名 `LinkGate`、`ReviewBlock`、`InviteGate`）
- 判定接口：`GET /v1/decide?invite=CODE&s=可选短值&ref=可选来源`
- 健康检查：`GET /healthz`

## 本地启动

```bash
cp config.example.json config.json
mkdir -p data
cp ../account-oauth-hub/core/data/ip2region_v4.xdb data/
go run . -config ./config.json
```

或使用环境变量启动：

```bash
REVIEW_GUARD_LISTEN=127.0.0.1:8090 \
REVIEW_GUARD_DATA_FILE=./data/state.json \
REVIEW_GUARD_ADMIN_TOKEN=replace-me \
REVIEW_GUARD_COOKIE_SECRET=replace-me \
go run .
```

旧变量 `LINK_GATE_*` 与 `REVIEW_BLOCK_*` 继续兼容读取。

## 判断顺序

1. 邀请不存在或已停用：不放行，停用且开启关闭期 Cookie 时写入普通页 Cookie。
2. 来源 Referer 命中屏蔽规则（或已写入来源拦截 Cookie）：直接拦截（`ok: false, pass: false, code: "source_blocked"`）。
3. 地区命中屏蔽规则（或未知地区且开启“地区未知时拦截”）：直接拦截（`region_blocked` / `region_unknown`）。
4. 邀请处于拦截限制期（未开放）：不放行（`ok: true, pass: false, code: "access_restricted"`）。
5. 动态后缀 `s` 无效/过期，或仍记录为限制态，或命中粘性 Cookie：不放行（`token_invalid` / `session_locked`）。
6. 满足放行条件：允许进入 OAuth（`ok: true, pass: true, code: "allowed"`）。

## 判定接口

```http
GET /v1/decide?invite=CODE&s=可选短值&ref=可选来源
```

返回：

```json
{
  "ok": true,
  "pass": true,
  "code": "allowed",
  "allow": { "oauth": true, "form": true, "registration": true },
  "link_token": "需要时返回给前端补充到 s"
}
```

公开响应不包含内部阶段名称（如 `review`）。

## 前端检测 SDK

```html
<script src="/sdk.js"></script>
<script>
  // 1. 直接返回布尔值，判断是否可放行
  const ok = await ReviewGuard.canPass("PASS01");

  // 2. 按放行 / 拦截自动分流执行回调
  await ReviewGuard.guard("PASS01", {
    onPass(res) { /* 显示 Success 页面 */ },
    onBlock(res) { /* 显示拦截信息：res.code */ },
  });

  // 3. 获取完整判定对象
  const res = await ReviewGuard.check("PASS01", { syncUrl: true });
</script>
```

## 对接 Account Hub

```bash
LINK_GATE_URL=http://127.0.0.1:8090
LINK_GATE_ADMIN_TOKEN=与管理令牌相同
```

响应结构完全兼容 `account-oauth-hub` 现有客户端解析逻辑（`ok`、`allow.oauth`、`allow.form`、`allow.registration`、`link_token`）。

## 部署

`deploy.sh` 与 `deploy/nginx.conf` 已同步为 `review-guard` 与 `/review-guard/` 路径（按需手动执行）。
