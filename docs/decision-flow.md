# 判定流程图与「有 App 网页下载页」拦截说明

## 一、直观结论：Referer 与地区拦截在有 App 的网页下载页管用吗？

**分三层看：**

| 环节 | Referer 来源拦截 | 地区 IP 拦截 | 粘性锁定方式 |
| --- | --- | --- | --- |
| **APK 直链下载接口**（如 `/xinyuan/apk`、`/starisle/apk`、`/api/public/invites/apk`） | **不管用**：兜底校验存在性时可能调 `/v1/decide`，但只看 `code != "invite_not_found"`，忽略 `source_blocked` 直接发包 | **不管用**：同上，刻意保留“先下包、打开 App 再锁死” | 把渠道码打进 APK，等 App 首次启动判定 |
| **独立网页下载落地页**（若主动接入 `sdk.js` 或服务端透传 `/v1/decide`） | **管用（有边界）**：浏览器带跨站 `Referer`、`ref`、`utm_*`、`from`、`source`、`src`、`channel`、`via` 或非域名 UA 关键词时命中 `source_blocked`；但微信/短信/剪贴板跳转或 `noreferrer` 会丢失来源 | **管用**：前提是后端透传真实访客 IP（`X-Forwarded-For`），且配好 `ip2region_v4.xdb` 或高德/腾讯定位 Key | 靠 `_ga` 粘性 Cookie（服务端透传推荐）；**注意网页端不要误传 `deviceId`** |
| **App 安装后启动判定**（如 `/api/public/gate/state`） | **基本不管用**：原生 App HTTP 请求天然没有网页 `Referer` 和页面 URL 来源参数（除非规则是非域名关键词且命中 `User-Agent`，或 App 主动传来源） | **管用**：后端透传 App 真实公网 IP，命中屏蔽省/市返回 `region_blocked`（未知且开 `fail_closed_region` 返回 `region_unknown`） | 靠 `deviceId` 写入服务端 `device_locks` **永久锁死**（即使换开放渠道码也返回 `device_locked`） |

> **关键提醒（防误锁）**：当应用类型为 `type=app`（`starisle`、`xinyuan` 或配了 `artifact_url_template` 的应用）时，只要请求带了 `deviceId` 且命中除 `invite_not_found` 外的任意拦截码（包括 `source_blocked`、`region_blocked`、`region_unknown`、`access_restricted`、`condition_failed`、`token_invalid`、`session_locked`、`invite_disabled`），服务端都会返回 `permanent_lock: true` 并永久锁死该 `deviceId`。因此**网页下载页通常不要传 `deviceId`**。

---

## 二、`/v1/decide` 完整判定流程图

![ReviewGuard 判定流程图](decision-flow.svg)

---

## 三、完整返回结果速查表

按 `server.go` 与 `policy.go` 中的严格短路顺序排列（上方命中即返回，不再执行下方检查）：

| 顺序 | 触发条件 | `ok` | `pass` | `code` | `allow.oauth` | `allow.form` | `allow.registration` | `Set-Cookie` | `link_token` | `permanent_lock`（仅 `type=app`） |
| :---: | --- | :---: | :---: | --- | :---: | :---: | :---: | --- | --- | :---: |
| 0 | `type=app` 且带 `deviceId`，命中 `localLocked=1` 或已在 `device_locks` | `true` | `false` | `device_locked` | `false` | `true` | `false` | 无 | 无 | `true` |
| 1 | 渠道码不存在（`app_id:code`） | `true` | `false` | `invite_not_found` | `false` | `true` | `false` | 无 | 无 | `false` |
| 2 | 渠道已停用（`enabled == false`） | `true` | `false` | `invite_disabled` | `false` | `true` | `false` | 若开 `closed_cookie_enabled`：`p` 类 | 无 | `true` |
| 3 | 命中来源屏蔽规则或已有 `b` 类 Cookie | `false` | `false` | `source_blocked` | `false` | `true` | `false` | `b` 类（`block_cookie_ttl_hours`） | 若开动态后缀：`f` | `true` |
| 4a | 配了 `blocked_regions` 且 IP 命中省/市 | `false` | `false` | `region_blocked` | `false` | `true` | `false` | 无 | 若开动态后缀：`f` | `true` |
| 4b | 配了 `blocked_regions`，IP 未知且开 `fail_closed_region` | `false` | `false` | `region_unknown` | `false` | `true` | `false` | 无 | 若开动态后缀：`f` | `true` |
| 5 | 渠道处于限制/审核期（`live == false`） | `true` | `false` | `access_restricted` | `false` | `true` | `true` | 若开 `closed_cookie_enabled`：`p` 类 | 若开动态后缀：`f` | `true` |
| 6 | 扩展字段配了条件、请求传了同名参数且未通过 | `true` | `false` | `condition_failed` | `false` | `true` | `true` | 无 | 无 | `true` |
| 7 | 传入 `s` 参数但签名无效/过期/不匹配 | `true` | `false` | `token_invalid` | `false` | `true` | `true` | 若开 `sticky_review`：`r` 类 | 若开动态后缀：`f` | `true` |
| 8 | `s` 有效且绑定模式为 `f`（限制态） | `true` | `false` | `session_locked` | `false` | `true` | `true` | 若开 `sticky_review`：`r` 类 | 无 | `true` |
| 9 | 已有粘性 Cookie：`p` 类，或（开 `sticky_review` 且 `r` 类） | `true` | `false` | `session_locked` | `false` | `true` | `true` | 无 | 无 | `true` |
| 10 | 全部通过 | `true` | `true` | `allowed` | `true` | `true` | `true` | 无 | 未传有效 `s` 且开动态后缀：`o` | `false` |

### 参数识别补充

- **应用 ID**：`app`（兼容 `a`），缺省为 `default`。
- **渠道码**：依次读取 `invite` → 应用自定义 `link_param` → `i` / `c` / `ch`（接口字段名保持 `invite` 兼容）。
- **设备 ID**（仅 `type=app`）：依次读取 `deviceId` / `device_id` / `androidId`。
- **来源信号**：`Referer` 请求头、`ref` 查询参数（均忽略与 `Host`/`X-Forwarded-Host` 同域名的值）、URL 来源参数（`utm_source`、`utm_medium`、`utm_campaign`、`from`、`source`、`src`、`ref`、`channel`、`via`）；**非域名**规则还会对 `User-Agent` 做不区分大小写的子串匹配。
