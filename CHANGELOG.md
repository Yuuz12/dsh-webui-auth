# Changelog

All notable changes to `dsh-webui-auth` are documented in this file.

## [0.4.2] - 2026-12-21

### Fixed
- **修复关闭「启用 DSH 原生令牌登录」后 DSH Desktop 重启崩溃（`desktop welcome: Web request failed`）**：
  - Node 22+/24 内置 undici `fetch()` 与 `WebSocket` 会默认附带 `sec-fetch-mode: cors|websocket` 请求头；原先仅放行 `?token=` 且拒绝所有 `sec-fetch-mode` 的判断误拦了 Electron 主进程在 `openInitialWindow` 阶段发出的本地 `/api/*` 请求（返回 `401` 导致桌面端启动失败）。
  - 在 `index.js` 中扩展 `isElectronMainProcessRequest`，对本机回环直连（非反代网关）、不含浏览器专属 `Sec-Fetch-Dest` / `Sec-Fetch-Site` 头且 UA 为空或 `node`/`undici` 的 Electron 主进程 HTTP 请求与已认证 WebSocket 升级予以放行（继续交由 DSH 内核 `auth` 与 `403` 来源栅栏校验），同时保持对浏览器、远端及反代端原生令牌请求的严格拦截。
  - 新增真实本地 `http.createServer` + 原生 Node `fetch()` 往返单测与 `sec-fetch-mode: websocket` 升级单测（33 项测试全绿）。

## [0.4.1] - 2026-12-20

### Added
- **安全反代接入网关（Reverse Proxy Gateway）**（[lib/reverse-proxy.js](lib/reverse-proxy.js)）：
  - 在「设置 → 身份认证 → 反代网关」提供一键开启/关闭对外反代端口功能，无需重启 DSH 添加 `--trusted-host` 即可对接 Nginx / Caddy / FRP / Cloudflare Tunnel。
  - **四层零信任防护**：TCP 层 Fail-Closed 来源 IP/CIDR 白名单（非白名单静默断连、拒绝 `0.0.0.0/0` 等过宽网段、无外部 IP 时自动仅绑 `127.0.0.1`）、严格 `Host` / `Origin` / `Sec-Fetch-Site` 域名白名单（禁止通配符 `*` 与 `X-Forwarded-Host` 降级）、默认启用的 256-bit 共享密钥头（`X-DSH-Proxy-Secret`，支持一键轮换）与 `X-Forwarded-Proto: https` 校验（自动为 `Set-Cookie` 补齐 `; Secure`）。
  - **防 IP 伪造与最小权限控制面**：按 `X-Forwarded-For` 最右不可信 IP 提取真实客户端 IP；开启端口、修改白名单与查看/轮换密钥仅限本机直连操作（通过启动期内部 hop 令牌防绕过），关闭端口支持任意已登录会话一键急停并立即销毁全部活跃 HTTP / WebSocket 连接；禁用密码认证时自动停止网关；DSH 重启默认关闭并支持按需勾选自动恢复。
  - 内置 Nginx / Caddy / FRP / Cloudflare Tunnel 配置模板一键复制，以及完整安全审计事件记录。
- **「启用 DSH 原生令牌登录」开关**（默认开启）：
  - 支持在「设置 → 身份认证 → 账号密码」中开关 DSH 原生令牌（`?token=` 与扫码配对）准入；关闭后浏览器与反代端仅允许账号密码会话访问页面、`/api/*` 与 WebSocket，桌面端启动时亦强制验证账号密码。
- **主动登出与密码会话过期强制验密（含桌面端）**：
  - 修复 DSH Desktop（Electron 壳）点击「退出登录」后仍由原生令牌直接进入的问题：新增客户端 + 服务端双重重验守卫与桌面端专用校验端点 `POST /dsh-webui-auth/session-verify`，用户主动登出、会话超时/改密吊销或 `ttl=0` 重开应用后，无论是否启用原生令牌均覆盖全屏验证界面并要求重新输入账号密码。
  - 浏览器/反代端退出登录时清除请求中全部 `dsh-auth-*` 原生 Cookie 并下发 `HttpOnly` 重验标记（`dsh_wua_reauth` / `dsh_wua_bound`），主动登出或会话过期后不再回退至原生令牌放行。

### Changed
- **设置面板 UI 全面重构**（[lib/client.js](lib/client.js)）：
  - 拆分为「账号密码 / 反代网关 / 安全记录」三段式页签，贴合 DSH 原生深浅色设计语言；升级为单层扁平卡片、对称网格布局与拨动开关，全面优化桌面端与窄屏移动端排版。

### Fixed
- 修复插件激活时读取未注入的 `ctx` 属性触发 Cordis `cannot get property without inject` 警告的问题，并在测试中引入严格 Cordis Proxy 校验。

## [0.4.0] - 2026-12-13

- 适配 **DSH >= 0.3.0-rc.1** 公开认证扩展点（`connection.authentication`、`webserver/request`、`webserver/upgrade`、路由显式 `auth` 策略），与内核原生 Token 登录和扫码配对并存。
- 新增 `lib/session-peers.js` 管理每会话 owner Peer 与 WebSocket 生命周期，退出或改密立即断线。
- 移除 0.2.x 旧版私有路由表劫持逻辑，重写中英文 README 与 19 项单元测试。
