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
      <h3>Settings, Sessions &amp; Secure Reverse Proxy Gateway</h3>
      <ul>
        <li>Change credentials, toggle <b>Allow DSH Native Token Login</b> (ON by default), or disable password auth in <b>Settings → 身份认证</b></li>
        <li>Configurable session lifetime: Browser session / 1h / 12h / 1d / 3d — takes effect immediately</li>
        <li>Sessions persist to disk across DSH restarts</li>
        <li>Explicit logout or expired password sessions (including DSH Desktop) always require password re-verification regardless of native tokens, and immediately close active WebSockets</li>
        <li>Built-in <b>one-click Reverse Proxy Gateway</b>: fail-closed TCP peer IP allowlist + strict Host/Origin domain allowlist + 256-bit shared proxy secret + HTTPS enforcement, with copyable Nginx / Caddy / FRP / Cloudflare Tunnel snippets</li>
        <li>Built-in recent activity &amp; gateway audit log with HMAC-pseudonymized client IPs</li>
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

## Reverse Proxy Gateway (One-Click Secure Ingress Port)

Inside **Settings → 身份认证**, a built-in **Reverse Proxy Gateway** lets you expose DSH behind Nginx / Caddy / FRP / Cloudflare Tunnel with one click — no DSH restart or `--trusted-host` flag needed:

- **Zero-trust 4-layer defense by default**:
  1. **Fail-closed TCP Peer IP / CIDR Allowlist**: only loopback (`127.0.0.1`/`::1`) and explicitly configured reverse-proxy IPs/CIDRs may connect (broad wildcards like `0.0.0.0/0` are rejected); non-allowlisted peers are silently destroyed at TCP accept. When no remote proxy IP is configured, the gateway binds strictly to `127.0.0.1`.
  2. **Strict `Host` / `Origin` / `Sec-Fetch-Site` Allowlist**: exact reverse-proxy domains/hosts only (no `*` wildcards), blocking DNS rebinding, CSRF, Cross-Site WebSocket Hijacking (CSWSH), and direct-IP bypass.
  3. **256-bit Shared Proxy Secret (`X-DSH-Proxy-Secret`, ON by default)**: constant-time verification, stripped before forwarding upstream, preventing same-LAN/same-host bypass; includes one-click secret rotation and ready-to-copy Nginx / Caddy / FRP / Cloudflare Tunnel snippets.
  4. **HTTPS Enforcement (ON by default)**: verifies `X-Forwarded-Proto: https`, automatically hardens upstream `Set-Cookie` headers with `; Secure`, and extracts the rightmost untrusted IP from `X-Forwarded-For` to prevent rate-limit spoofing.
- **Least-privilege control boundary & kill switch**:
  - Requires password authentication to be enabled first; auto-stops immediately if password authentication is disabled.
  - Defaults to OFF after DSH restarts (with an opt-in "auto-restore on startup" checkbox).
  - Starting the port, editing allowlists, and viewing/rotating the secret are **strictly local-only (`127.0.0.1`)**; stopping the port works from any authenticated session as an **instant kill switch** that tears down all active HTTP and WebSocket sockets.

## FAQ

<details>
<summary><b>Where are data files stored?</b></summary>

- **npm / GitHub installs**: `.dsh-webui-auth/` next to `node_modules` (typically `~/.dsh/profiles/web/.dsh-webui-auth/`), preserved across upgrades.
- **Local `link:` installs**: inside the plugin source directory.

</details>

<details>
<summary><b>Getting <code>403 forbidden</code> behind a reverse proxy or on LAN?</b></summary>

DSH 0.3.0+ enforces Host/Origin trust in core. You can either use the built-in **Reverse Proxy Gateway** under **Settings → 身份认证** (no DSH restart required), or pass `--trusted-host <host[:port]>` when starting DSH.

</details>

<details>
<summary><b>Still signed in after closing Chrome/Edge in "Browser session" mode?</b></summary>

Chrome / Edge preserves session cookies when "Continue where you left off" or background apps are enabled. Disable those options or test in an Incognito/InPrivate window (the server also expires idle browser sessions after 30 minutes).

</details>
