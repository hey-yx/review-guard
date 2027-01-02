# 应用 Webhook 对接

ReviewGuard 的应用配置支持为每个应用单独设置出站 Webhook。当前用于在渠道保存后通知业务端刷新制品，例如让 `account-oauth-hub` 为新渠道生成专属 APK。

## 配置

在管理台「管理应用」中配置以下字段：

| 字段 | 说明 |
| --- | --- |
| `artifact_url_template` | 渠道专属制品下载地址模板，支持 `{app}` 和 `{code}`，仅作为管理台链接展示 |
| `webhook_url` | 接收事件的服务端地址，必须是 `http://` 或 `https://` |
| `webhook_secret` | 可选签名密钥；配置后每个请求都会携带 `X-RG-Signature` 签名 |

Webhook 按应用隔离。不同应用可以使用不同地址和密钥；未配置 `webhook_url` 的应用不会发送请求。

## 触发时机

当前只发送一个事件：

| 事件 | 触发条件 |
| --- | --- |
| `invite.saved` | 渠道新增成功，或现有渠道保存成功 |

以下操作当前不会触发 Webhook：

- 删除渠道
- 修改应用名称、入口地址或策略
- 修改全局设置

事件在保存接口返回后异步发送，不阻塞管理台保存操作。ReviewGuard 当前没有持久化待发送队列或投递历史，因此接收端必须允许重复请求，并在自身侧保证幂等。

## 请求格式

```http
POST /your/webhook HTTP/1.1
Content-Type: application/json
X-RG-Event: invite.saved
X-RG-Signature: sha256=<hex>
```

未配置 `webhook_secret` 时不会发送 `X-RG-Signature`。生产环境应始终配置密钥。

请求体示例：

```json
{
  "event": "invite.saved",
  "app_id": "xinyuan",
  "code": "CHANNEL01",
  "invite": {
    "app_id": "xinyuan",
    "code": "CHANNEL01",
    "note": "渠道备注",
    "params": {
      "points": "2000"
    },
    "enabled": true,
    "live": true,
    "created_at": "2027-01-02T00:00:00Z",
    "updated_at": "2027-01-02T00:00:00Z"
  },
  "ts": 1798819200
}
```

字段说明：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `event` | string | 事件名，当前固定为 `invite.saved` |
| `app_id` | string | 应用 ID |
| `code` | string | 渠道码，已去除首尾空格并转为大写 |
| `invite` | object | 保存后的完整渠道对象；`note`、`params`、`app_id` 可能省略 |
| `invite.enabled` | bool | 渠道是否启用 |
| `invite.live` | bool | 渠道是否处于开放阶段 |
| `invite.created_at` | RFC 3339 | 首次创建时间 |
| `invite.updated_at` | RFC 3339 | 本次保存时间 |
| `ts` | number | 事件生成时间，Unix 秒，UTC |

`note` 和 `params` 可能包含业务配置，应视为内部数据，不要返回给无权访问管理端的人。

## 签名校验

配置 `webhook_secret` 后，`X-RG-Signature` 的值为：

```text
sha256=<小写十六进制 HMAC 结果>
```

计算方法：

```text
HMAC(key = webhook_secret, message = 原始 HTTP 请求体字节)
```

接收端必须使用**未经重新序列化的原始请求体**校验签名。先解析 JSON 再重新编码会改变空白、字段顺序或转义方式，导致签名不匹配。

校验步骤：

1. 读取 `X-RG-Signature`，确认它以 `sha256=` 开头。
2. 使用应用对应的 `webhook_secret` 计算原始请求体的 HMAC。
3. 使用常量时间比较函数比较十六进制结果。
4. 校验失败立即返回 `401`。

请求体中的 `ts` 同样受签名保护。业务端如需限制重放窗口，可在验签后自行检查 `ts`；APK 构建等天然幂等操作也可以直接按 `app_id + code + updated_at` 去重。

## 接收端响应与重试

- 单次请求超时为 5 秒。
- 返回任意 `2xx`：视为成功。
- 返回 `4xx`：视为永久失败，不再重试。
- 返回 `5xx`、网络错误或超时：1.5 秒后重试一次。
- 总共最多发送 2 次，不会无限重试。
- ReviewGuard 会丢弃响应体，不解析业务端返回 JSON。

因此接收端应尽快完成验签和入队，把耗时任务放到后台。重复请求可能携带完全相同的报文，接收端应使用 `app_id + code + invite.updated_at` 或同等幂等键去重。

## Python 接收端最小示例

以下示例只使用 Python 标准库，展示验签、事件筛选和幂等入队位置：

```python
import hashlib
import hmac
import json


def receive_review_guard_webhook(raw_body: bytes, signature: str, secret: str):
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return 401, {"ok": False, "error": "invalid signature"}

    payload = json.loads(raw_body.decode("utf-8"))
    if payload.get("event") != "invite.saved":
        return 200, {"ok": True, "ignored": True}

    app_id = str(payload.get("app_id") or "").strip().lower()
    code = str(payload.get("code") or "").strip().upper()
    if not app_id or not code:
        return 400, {"ok": False, "error": "missing app_id or code"}

    # 在这里按 app_id + code + invite.updated_at 做幂等判断，并异步排队。
    return 202, {"ok": True, "queued": True}
```

实际 HTTP 框架接入时，应传入框架提供的原始请求体，不要重新序列化 JSON。

## Account OAuth Hub APK 自动构建

当前 `account-oauth-hub` 的接法如下：

| ReviewGuard 应用字段 | 配置 |
| --- | --- |
| `artifact_url_template` | `https://hey-yx.com/accounts/{app}/apk?code={code}` |
| `webhook_url` | `http://account-oauth-hub:8799/internal/rg-hook` |
| `webhook_secret` | 与 Account Hub 使用的 `LINK_GATE_ADMIN_TOKEN` 相同 |

链路：

1. 管理员在 ReviewGuard 新增或修改 `xinyuan` / `starisle` 渠道。
2. ReviewGuard 发送 `invite.saved`。
3. Account Hub 校验 HMAC，提取 `app_id` 与 `code`。
4. 对 `xinyuan`、`starisle` 排队生成对应渠道 APK。
5. 下载地址仍使用应用配置的 `artifact_url_template`。

Account Hub 的 Hook 是内部服务地址，应只通过 Docker 私有网络、回环地址或受控内网访问，不要直接暴露到公网。若跨主机部署，应改用 HTTPS 并限制来源。

仅修改 Account Hub 的打包代码不会自动刷新已经处于 `ready` 状态的 APK；发布新客户端逻辑后，需要对该渠道执行一次强制重打，或先清除旧构建记录再让 Hook 重新排队。

## 联调检查

1. 向 `webhook_url` 发送无签名请求，接收端应返回 `401`。
2. 使用正确密钥发送空渠道码的签名测试报文，接收端应返回成功但不创建构建任务。
3. 在测试应用保存一个专用渠道，确认接收端收到 `invite.saved`，并核对 `app_id`、`code`、`updated_at`。
4. 人工重放同一报文，确认不会生成重复任务。
5. 让接收端返回 `503`，确认 ReviewGuard 只再重试一次，不持续轰炸。
