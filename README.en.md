<div align="center">

# dsh-webui-auth

**Password authentication plugin for DeepSeek Harness (DSH) WebUI**

Zero dependencies · No core patching · Coexists with native Token &amp; QR pairing

English · [中文](README.md)

</div>

> [!IMPORTANT]
> `0.4.0+` requires **DSH `>= 0.3.0-rc.1`**.  
> For DSH `<= 0.2.x`, pin `0.3.7`: `npx @deepseek-ai/dsh plugin --profile web add dsh-webui-auth@0.3.7`

## Features & Preview

<table>
  <tr>
    <td width="42%" valign="middle">
      <h3>Login Gate &amp; Security</h3>
      <ul>
        <li>Redirects unauthenticated browser visits to the login page and returns to the original path after sign-in</li>
        <li>Automatically matches DSH's light / dark appearance setting</li>
        <li>First-run setup requires a per-boot token (from DSH logs or <code>setup-token</code>) to prevent unauthorized claiming</li>
        <li><code>scrypt</code> password hashing + per-IP rate limiting (HTTP <code>429</code> after 5 failures/min)</li>
        <li>Coexists cleanly with DSH's native <code>?token=</code> links and QR pairing</li>
      </ul>
    </td>
    <td width="58%" align="center" valign="middle">
      <img src="docs/login.png" width="100%" alt="DSH WebUI Login">
    </td>
  </tr>
  <tr>
    <td width="42%" valign="middle">
      <h3>Settings &amp; Session Management</h3>
      <ul>
        <li>Change credentials or disable password auth directly in <b>Settings → 身份认证</b></li>
        <li>Configurable session lifetime: Browser session / 1h / 12h / 1d / 3d — takes effect immediately</li>
        <li>Sessions persist to disk across DSH restarts</li>
        <li>Logging out or changing passwords immediately revokes sessions and closes active WebSockets</li>
        <li>Built-in recent activity log with HMAC-pseudonymized client IPs</li>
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

**Restart DSH** after installing or uninstalling. Startup prints `dsh-webui-auth: http://.../dsh-webui-auth/login`.

## Quick Start

1. **First-run setup**: open the WebUI to enter setup mode, supply the per-boot setup token (from DSH logs or the `setup-token` file in the data directory), and create an admin username and strong password (≥ 8 chars with upper, lower, digit, and symbol). Users entering via `?token=` can also configure it in **Settings → 身份认证**.
2. **Log out / Disable**: manage from **Settings → 身份认证**. Disabling hands access back to DSH's native token authentication.
3. **Forgot password**: delete `dsh-webui-auth.json` in the data directory and restart DSH (or wait up to 1 minute) to run setup again.
4. **Full audit log**: run `node index.js audit --limit 50` from the plugin directory.

## FAQ

<details>
<summary><b>Where are data files stored?</b></summary>

- **npm / GitHub installs**: `.dsh-webui-auth/` next to `node_modules` (typically `~/.dsh/profiles/web/.dsh-webui-auth/`), preserved across upgrades.
- **Local `link:` installs**: inside the plugin source directory.

</details>

<details>
<summary><b>Getting <code>403 forbidden</code> behind a reverse proxy or on LAN?</b></summary>

DSH 0.3.0+ enforces Host/Origin trust in core — pass `--trusted-host <host[:port]>` when starting DSH.

</details>

<details>
<summary><b>Still signed in after closing Chrome/Edge in "Browser session" mode?</b></summary>

Chrome / Edge preserves session cookies when "Continue where you left off" or background apps are enabled. Disable those options or test in an Incognito/InPrivate window (the server also expires idle browser sessions after 30 minutes).

</details>
