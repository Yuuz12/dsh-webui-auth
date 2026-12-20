<div align="center">

# dsh-webui-auth

**Password login &amp; one-click secure reverse proxy gateway for DeepSeek Harness (DSH) WebUI and Desktop**

Zero dependencies · No core patching · Web &amp; Desktop · Optional native token auth

English · [中文](README.md) · [Changelog](CHANGELOG.md)

</div>

> [!IMPORTANT]
> `0.4.0+` requires **DSH `>= 0.3.0-rc.1`**.  
> For DSH `<= 0.2.x`, pin `0.3.7`: `npx @deepseek-ai/dsh plugin --profile web add dsh-webui-auth@0.3.7`

## Core Features

- **Password Authentication**: Protects both WebUI and Desktop with `scrypt` password hashing, per-IP rate limiting, and persistent sessions. Explicit logout or session expiry always enforces password re-verification and immediately disconnects WebSockets.
- **One-Click Secure Reverse Proxy Gateway**: Open an ingress port from Settings without restarting DSH for `--trusted-host`. Includes fail-closed source IP & domain allowlists, shared secret header, HTTPS enforcement, and copy-ready Nginx / Caddy / FRP / Cloudflare Tunnel configs.
- **Native Token Control**: Coexists with DSH `?token=` links and QR pairing by default, with a setting to disable native token login whenever needed.
- **Audit Log & Local-Only Controls**: Matches DSH light/dark themes, logs pseudonymized auth & proxy events, restricts port startup and allowlist edits to localhost, and supports emergency one-click stop from any signed-in session.

## Preview

<table>
  <tr>
    <td width="42%" valign="middle">
      <h3>Login Gate &amp; Desktop Guard</h3>
      <ul>
        <li>Redirects unauthenticated browser visits to login and returns afterward</li>
        <li>First-run setup requires a per-boot <code>setup-token</code> from logs or disk</li>
        <li>Locks DSH Desktop immediately on logout or session expiry</li>
        <li>Matches DSH light / dark theme automatically</li>
      </ul>
    </td>
    <td width="58%" align="center" valign="middle">
      <img src="docs/login.png" width="100%" alt="DSH WebUI Login">
    </td>
  </tr>
  <tr>
    <td width="42%" valign="middle">
      <h3>Settings: Account · Proxy Gateway · Audit</h3>
      <ul>
        <li>Manage credentials, session TTL (browser / 1h / 12h / 1d / 3d), and native token toggle</li>
        <li>One-click reverse proxy port toggle, IP/domain allowlists, secret rotation, and config templates</li>
        <li>Inspect recent login and gateway block events (HMAC-pseudonymized IPs)</li>
      </ul>
    </td>
    <td width="58%" align="center" valign="middle">
      <img src="docs/settings.png" width="100%" alt="Settings → Authentication">
    </td>
  </tr>
</table>

## Install & Uninstall

Requires pnpm enabled (`corepack enable pnpm`):

```sh
# Install (recommended)
npx @deepseek-ai/dsh plugin --profile web add dsh-webui-auth

# Or install from GitHub
npx @deepseek-ai/dsh plugin --profile web add github:Yuuz12/dsh-webui-auth

# Uninstall
npx @deepseek-ai/dsh plugin --profile web remove dsh-webui-auth
```

**Restart DSH** after installing or uninstalling. Startup logs print `dsh-webui-auth: http://.../dsh-webui-auth/login`.

## Quick Start

1. **Create an account**: open the WebUI, enter the per-boot setup token (from DSH logs or `setup-token`), and set a strong password — or configure it under **Settings → 身份认证**.
2. **Enable reverse proxy**: once password auth is enabled, open **Settings → 身份认证 → 反代网关**, enter your domain (and proxy server IP if remote), click **开启端口**, and copy the generated proxy config.
3. **Forgot password**: delete `dsh-webui-auth.json` in the data directory and restart DSH (or wait ~1 minute) to reset.
4. **Full audit log**: run `node index.js audit --limit 50` from the plugin directory.

## FAQ

<details>
<summary><b>Where are data files stored?</b></summary>

- **npm / GitHub installs**: `.dsh-webui-auth/` next to `node_modules` (typically `~/.dsh/profiles/web/.dsh-webui-auth/`), preserved across upgrades.
- **Local `link:` installs**: inside the plugin source directory.

</details>

<details>
<summary><b>Getting <code>403 forbidden</code> behind a reverse proxy?</b></summary>

Use the built-in **Reverse Proxy Gateway** under **Settings → 身份认证 → 反代网关** (no DSH restart needed), or start DSH with `--trusted-host <host[:port]>`.

</details>

<details>
<summary><b>Still signed in after closing Chrome/Edge in "Browser session" mode?</b></summary>

Chrome / Edge preserves session cookies when "Continue where you left off" or background apps are enabled. Disable those options or test in an Incognito/InPrivate window (idle browser sessions also expire server-side after 30 minutes).

</details>
