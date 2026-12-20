<div align="center">

# dsh-webui-auth

**为 DeepSeek Harness（DSH）WebUI 添加账号密码登录保护**

零外部依赖 · 不改核心源码 · 与 DSH 原生令牌及扫码配对并存

[English](README.en.md) · 中文

</div>

> [!IMPORTANT]
> `0.4.0+` 仅支持 **DSH `>= 0.3.0-rc.1`**。  
> DSH `<= 0.2.x` 请安装旧版：`npx @deepseek-ai/dsh plugin --profile web add dsh-webui-auth@0.3.7`

## 功能与界面演示

<table>
  <tr>
    <td width="42%" valign="middle">
      <h3>登录页 &amp; 安全防护</h3>
      <ul>
        <li>未认证浏览器访问 WebUI 自动跳转登录页，登录后回到原页面</li>
        <li>自动跟随 DSH 的浅色 / 深色外观设置</li>
        <li>首次初始化需输入启动日志或 <code>setup-token</code> 文件中的一次性令牌，防止暴露窗口被抢注</li>
        <li><code>scrypt</code> 密码哈希 + 单 IP 限流（1 分钟 5 次失败返回 <code>429</code>）</li>
        <li>与 DSH 原生 <code>?token=</code> 链接和扫码配对并存</li>
      </ul>
    </td>
    <td width="58%" align="center" valign="middle">
      <img src="docs/login.png" width="100%" alt="DSH WebUI 登录页">
    </td>
  </tr>
  <tr>
    <td width="42%" valign="middle">
      <h3>设置页、会话管理 &amp; 安全反代网关</h3>
      <ul>
        <li>在「设置 → 身份认证」直接修改账号密码、开关「启用 DSH 原生令牌登录」（默认开启）或禁用密码认证</li>
        <li>可选会话有效期：关闭浏览器失效 / 1 小时 / 12 小时 / 1 天 / 3 天，修改立即生效</li>
        <li>会话持久化到磁盘，重启 DSH 不掉线</li>
        <li>退出登录或密码会话过期后（含桌面端）强制重新验证账号密码，不再被原生令牌静默放行；同时立即清除登录态并断开 WebSocket</li>
        <li>内置<b>一键启停反代接入网关</b>：TCP 来源 IP 白名单静默拦截 + Host/Origin 域名白名单 + 256-bit 共享密钥头 + HTTPS 校验，支持 Nginx / Caddy / FRP / Cloudflare Tunnel 一键复制配置</li>
        <li>内置最近登录与反代安全审计记录，客户端 IP 自动 HMAC 假名化不落明文</li>
      </ul>
    </td>
    <td width="58%" align="center" valign="middle">
      <img src="docs/settings.png" width="100%" alt="设置 → 身份认证">
    </td>
  </tr>
</table>

## 安装与卸载

需本机已启用 pnpm（`corepack enable pnpm`）：

```sh
# 安装（推荐）
npx @deepseek-ai/dsh plugin --profile web add dsh-webui-auth

# 或从 GitHub 安装
npx @deepseek-ai/dsh plugin --profile web add github:Yuuz12/dsh-webui-auth

# 卸载
npx @deepseek-ai/dsh plugin --profile web remove dsh-webui-auth
```

安装或卸载后**重启 DSH** 即生效，启动日志会额外输出登录入口 `dsh-webui-auth: http://.../dsh-webui-auth/login`。

## 快速上手

1. **首次创建账号**：打开 WebUI 进入初始化页面，输入本次启动的初始化令牌（见 DSH 日志或数据目录的 `setup-token` 文件），设置用户名和密码（≥ 8 位，含大小写字母、数字和特殊符号）。通过 `?token=` 进入的用户也可直接在「设置 → 身份认证」创建。
2. **退出 / 禁用**：在「设置 → 身份认证」操作。退出登录会回到登录页；禁用认证后退回 DSH 原生令牌登录。
3. **忘记密码**：删除数据目录中的 `dsh-webui-auth.json`，重启 DSH（或等待约 1 分钟自动生效）即可重新初始化。
4. **查看完整审计日志**：在插件目录运行 `node index.js audit --limit 50`。

## 反代接入网关（一键安全对外端口）

在「设置 → 身份认证」下方提供内置 **反代接入网关**，无需重启 DSH 添加 `--trusted-host` 即可安全对接 Nginx / Caddy / FRP / Cloudflare Tunnel 等反向代理：

- **默认零信任四层防护**：
  1. **TCP 来源 IP / CIDR 白名单（Fail-Closed）**：仅放行本机（`127.0.0.1`/`::1`）与显式配置的反代来源 IP/CIDR（拒绝 `0.0.0.0/0` 等通配网段），非白名单在 TCP 连接建立瞬间静默断连；未填写外部反代 IP 时自动仅监听 `127.0.0.1`。
  2. **Host / Origin / Sec-Fetch-Site 严格域名白名单**：仅放行精确配置的反代域名（不支持 `*` 通配符），阻断 DNS Rebinding、CSRF、跨站 WebSocket 劫持与直连 IP 绕过。
  3. **256-bit 反代共享密钥头（`X-DSH-Proxy-Secret`，默认开启）**：常量时间比对并在转发前剥离，防止同网段/同宿主机绕过反代直连；界面提供密钥轮换与 Nginx / Caddy / FRP / Cloudflare 配置一键复制。
  4. **HTTPS 来源校验（默认开启）**：校验 `X-Forwarded-Proto: https` 并自动为 `Set-Cookie` 补齐 `; Secure`，同时按最右不可信 IP 清洗 `X-Forwarded-For` 防限流绕过。
- **最小权限与急停边界**：
  - 必须先启用账号密码认证才可开启端口；禁用密码认证时自动关闭。
  - DSH 重启后默认关闭（可在设置中按需勾选「重启后自动恢复开启」）。
  - 开启端口、修改白名单与查看/轮换密钥**仅限本机（`127.0.0.1`）操作**；关闭端口允许任意已登录会话**一键急停**并立即销毁全部活跃 HTTP / WebSocket 连接。

## 常见问题

<details>
<summary><b>数据文件保存在哪里？</b></summary>

- **npm / GitHub 安装**：存放在 `node_modules` 上级的 `.dsh-webui-auth/`（通常是 `~/.dsh/profiles/web/.dsh-webui-auth/`），升级插件不丢账号与会话。
- **本地源码 `link:` 安装**：存放在插件源码目录内。

</details>

<details>
<summary><b>反向代理 / 局域网访问返回 <code>403 forbidden</code>？</b></summary>

这是 DSH 0.3.0+ 内核自带的来源保护。推荐直接在「设置 → 身份认证 → 反代接入网关」中填写允许的反代域名并一键开启安全反代端口（无需重启 DSH），或在启动 DSH 时手动加上 `--trusted-host <域名或IP:端口>`。

</details>

<details>
<summary><b>设为「关闭浏览器失效」后，Chrome / Edge 重开仍未退出？</b></summary>

若浏览器开启了「启动时继续浏览上次打开的网页」或「关闭后继续运行后台应用」，Chrome / Edge 会主动保留会话 Cookie。关掉这两项或使用无痕窗口即可验证真实效果（静置 30 分钟后服务端也会强制过期）。

</details>
