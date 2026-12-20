<div align="center">

# dsh-webui-auth

**为 DeepSeek Harness（DSH）WebUI 与桌面端提供账号密码登录保护与一键安全反代网关**

零外部依赖 · 不改核心源码 · 适配网页与桌面端 · 原生令牌可开关

[English](README.en.md) · 中文 · [更新日志](CHANGELOG.md)

</div>

> [!IMPORTANT]
> `0.4.0+` 仅支持 **DSH `>= 0.3.0-rc.1`**。  
> DSH `<= 0.2.x` 请安装旧版：`npx @deepseek-ai/dsh plugin --profile web add dsh-webui-auth@0.3.7`

## 核心功能

- **账号密码登录**：支持 WebUI 与桌面端，`scrypt` 密码加密 + 防爆破限流 + 持久化会话；主动登出或会话过期后强制重新验密，并立即断开 WebSocket。
- **一键安全反代网关**：无需重启 DSH 加 `--trusted-host`，在设置页一键开关对外反代端口；内置来源 IP / 域名白名单、共享密钥头与 HTTPS 校验，支持 Nginx / Caddy / FRP / Cloudflare 一键复制配置。
- **原生令牌自由控制**：默认与 DSH 原生 `?token=` 及扫码配对并存，可在设置中随时关闭原生令牌登录。
- **安全审计与本机防护**：自动适配深浅色主题，内置假名化登录与拦截记录；开启端口和修改白名单仅限本机操作，任意已登录会话均可一键急停。

## 界面预览

<table>
  <tr>
    <td width="42%" valign="middle">
      <h3>登录页 &amp; 桌面端验证</h3>
      <ul>
        <li>未认证访问自动跳转登录页，登录后回到原页面</li>
        <li>首次初始化需验证启动日志 / <code>setup-token</code> 一次性令牌</li>
        <li>桌面端登出或会话过期自动锁定并要求重新验密</li>
        <li>自动跟随 DSH 深色 / 浅色外观</li>
      </ul>
    </td>
    <td width="58%" align="center" valign="middle">
      <img src="docs/login.png" width="100%" alt="DSH WebUI 登录页">
    </td>
  </tr>
  <tr>
    <td width="42%" valign="middle">
      <h3>设置页：账号 · 反代网关 · 安全记录</h3>
      <ul>
        <li>修改账号密码、会话有效期（关闭浏览器失效 / 1h / 12h / 1d / 3d）及原生令牌开关</li>
        <li>一键启停反代端口，配置域名/IP 白名单与共享密钥，复制反代模板</li>
        <li>查看最近登录与反代拦截审计记录（IP 经 HMAC 假名化）</li>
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

安装或卸载后**重启 DSH** 生效，启动日志会输出登录入口 `dsh-webui-auth: http://.../dsh-webui-auth/login`。

## 快速上手

1. **创建账号**：首次打开 WebUI 输入初始化令牌（见启动日志或数据目录 `setup-token`）设置账号密码，或在「设置 → 身份认证」直接创建。
2. **开启反代端口**：启用密码认证后，切到「设置 → 身份认证 → 反代网关」，填入允许访问的域名（跨机反代同时填反代服务器 IP），点击「开启端口」并复制对应反代模板即可。
3. **忘记密码**：删除数据目录中的 `dsh-webui-auth.json`，重启 DSH（或等待约 1 分钟）即可重置。
4. **查看完整审计**：在插件目录运行 `node index.js audit --limit 50`。

## 常见问题

<details>
<summary><b>数据文件保存在哪里？</b></summary>

- **npm / GitHub 安装**：位于 `node_modules` 上级的 `.dsh-webui-auth/`（通常为 `~/.dsh/profiles/web/.dsh-webui-auth/`），升级不丢配置与会话。
- **本地 `link:` 安装**：位于插件源码目录内。

</details>

<details>
<summary><b>反向代理访问返回 <code>403 forbidden</code>？</b></summary>

直接使用「设置 → 身份认证 → 反代网关」填写反代域名并开启端口即可（无需重启 DSH），或在启动 DSH 时手动加上 `--trusted-host <域名或IP:端口>`。

</details>

<details>
<summary><b>设为「关闭浏览器失效」后，Chrome / Edge 重开仍未退出？</b></summary>

若浏览器开启了「启动时继续浏览上次打开的网页」或「关闭后继续运行后台应用」，会主动保留会话 Cookie。关掉这两项或用无痕窗口即可验证（静置 30 分钟服务端也会强制过期）。

</details>
