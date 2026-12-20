window.__ModuleLoader__.load({
	id: 'dsh-webui-auth',
	factory: (require) => {
		var module = { exports: {} };
		var exports = module.exports;
		Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });
		let react = require('react');

		const inject = ['slots'];

		const CSS = [
			'.wua-root { display: flex; flex-direction: column; gap: 16px; width: 100%; max-width: 560px; min-width: 0; padding: 2px 0 8px; color: var(--dsw-alias-label-primary, #f9fafb); font-size: 13px; }',
			'.wua-root *, .wua-root *::before, .wua-root *::after { box-sizing: border-box; }',

			/* 顶部三段式切换栏（与 DSH 原生弹窗暗/浅色体系一致） */
			'.wua-seg { display: inline-flex; align-self: flex-start; gap: 2px; padding: 3px; border-radius: 9px; background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.12)); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.14)); }',
			'.wua-seg-btn { display: inline-flex; align-items: center; gap: 6px; height: 28px; padding: 0 12px; border: 0; border-radius: 6px; background: transparent; color: var(--dsw-alias-label-secondary, #999); font-size: 13px; font-weight: 400; cursor: pointer; transition: background-color 120ms ease, color 120ms ease; }',
			'.wua-seg-btn:hover { color: var(--dsw-alias-label-primary, #fff); }',
			'.wua-seg-btn.active { background: var(--dsw-alias-bg-layer-1, #232324); color: var(--dsw-alias-label-primary, #fff); font-weight: 500; box-shadow: 0 1px 2px rgba(0,0,0,0.18); }',
			'.wua-seg-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--dsw-alias-state-success-primary, #22c55e); flex-shrink: 0; }',

			/* 单层扁平卡片 */
			'.wua-panel { display: flex; flex-direction: column; gap: 14px; min-width: 0; }',
			'.wua-card { padding: 14px 16px; min-width: 0; border-radius: 10px; background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.08)); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.14)); }',
			'.wua-list-card { min-width: 0; border-radius: 10px; background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.08)); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.14)); overflow: hidden; }',
			'.wua-list-row { display: flex; flex-direction: column; gap: 8px; padding: 11px 14px; }',
			'.wua-list-row + .wua-list-row { border-top: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.12)); }',
			'.wua-list-main { display: flex; align-items: center; justify-content: space-between; gap: 12px; }',
			'.wua-list-text { display: flex; align-items: baseline; flex-wrap: wrap; gap: 2px 8px; min-width: 0; }',
			'.wua-list-title { font-size: 13px; color: var(--dsw-alias-label-primary, #fff); }',
			'.wua-list-meta { font-size: 12px; color: var(--dsw-alias-label-secondary, #888); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }',
			'.wua-list-sub { font-size: 12px; color: var(--dsw-alias-label-secondary, #888); }',

			/* Hero 状态头部 */
			'.wua-hero-top { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }',
			'.wua-hero-info { display: flex; flex-direction: column; gap: 3px; min-width: 0; }',
			'.wua-hero-title { margin: 0; font-size: 14px; font-weight: 600; color: var(--dsw-alias-label-primary, #fff); display: flex; align-items: center; gap: 8px; }',
			'.wua-hero-sub { margin: 0; font-size: 12px; color: var(--dsw-alias-label-secondary, #888); display: flex; align-items: center; gap: 6px; min-width: 0; }',
			'.wua-mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }',
			'.wua-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; background: var(--dsw-alias-label-tertiary, #777); }',
			'.wua-dot.on { background: var(--dsw-alias-state-success-primary, #22c55e); }',
			'.wua-chip { display: inline-flex; align-items: center; height: 20px; padding: 0 7px; border-radius: 5px; font-size: 12px; font-weight: 500; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; background: var(--dsw-alias-bg-layer-1, rgba(0,0,0,0.2)); color: var(--dsw-alias-label-primary, #fff); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.16)); }',
			'.wua-metrics { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.12)); font-size: 12px; color: var(--dsw-alias-label-secondary, #888); }',
			'.wua-metrics-items { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }',
			'.wua-metric strong { font-weight: 500; color: var(--dsw-alias-label-primary, #fff); margin-left: 4px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }',

			/* 表单网格与控件（严格统一圆角与行高，杜绝错位） */
			'.wua-cols2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; align-items: end; }',
			'.wua-port-grid { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 12px; align-items: end; }',
			'.wua-field { display: flex; flex-direction: column; gap: 6px; min-width: 0; }',
			'.wua-label-row { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }',
			'.wua-label { font-size: 12px; color: var(--dsw-alias-label-secondary, #999); white-space: nowrap; }',
			'.wua-label-hint { font-size: 12px; color: var(--dsw-alias-label-tertiary, #777); white-space: nowrap; }',
			'.wua-input, .wua-select { width: 100%; max-width: 100%; min-width: 0; height: 34px; padding: 0 10px; font-size: 13px; color: var(--dsw-alias-label-primary, #fff); background: var(--dsw-alias-bg-layer-2, #2c2c2e); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.18)); border-radius: 8px; outline: none; font-family: inherit; transition: border-color 120ms ease; }',
			'.wua-textarea { width: 100%; min-height: 58px; padding: 8px 10px; font-size: 12px; line-height: 1.5; resize: none; color: var(--dsw-alias-label-primary, #fff); background: var(--dsw-alias-bg-layer-2, #2c2c2e); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.18)); border-radius: 8px; outline: none; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; transition: border-color 120ms ease; }',
			'.wua-input:focus, .wua-select:focus, .wua-textarea:focus { border-color: var(--dsw-alias-border-l2, rgba(255,255,255,0.32)); }',
			'.wua-input:disabled, .wua-select:disabled, .wua-textarea:disabled { opacity: 0.55; cursor: not-allowed; }',
			'.wua-input::placeholder, .wua-textarea::placeholder { color: var(--dsw-alias-label-tertiary, #777); }',
			'.wua-input:-webkit-autofill, .wua-input:-webkit-autofill:hover, .wua-input:-webkit-autofill:focus { -webkit-text-fill-color: var(--dsw-alias-label-primary, #fff); -webkit-box-shadow: 0 0 0 1000px var(--dsw-alias-bg-layer-2, #2c2c2e) inset; box-shadow: 0 0 0 1000px var(--dsw-alias-bg-layer-2, #2c2c2e) inset; caret-color: var(--dsw-alias-label-primary, #fff); transition: background-color 999999s ease-in-out 0s; }',

			/* 拨动开关（替代原生复选框） */
			'.wua-switch { position: relative; width: 34px; height: 20px; padding: 0; border: 0; border-radius: 999px; background: var(--dsw-alias-border-l2, rgba(128,128,128,0.35)); cursor: pointer; flex-shrink: 0; transition: background-color 140ms ease; }',
			'.wua-switch::after { content: ""; position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: #fff; box-shadow: 0 1px 2px rgba(0,0,0,0.28); transition: transform 140ms ease; }',
			'.wua-switch.on { background: var(--dsw-alias-state-success-primary, #22c55e); }',
			'.wua-switch.on::after { transform: translateX(14px); }',
			'.wua-switch:disabled { opacity: 0.45; cursor: not-allowed; }',

			/* 内嵌密钥条 */
			'.wua-secret-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 6px 10px; border-radius: 6px; background: var(--dsw-alias-bg-layer-1, rgba(0,0,0,0.18)); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.12)); }',
			'.wua-secret-text { flex: 1; min-width: 0; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: var(--dsw-alias-label-secondary, #aaa); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }',
			'.wua-secret-text.revealed { color: var(--dsw-alias-label-primary, #fff); white-space: normal; word-break: break-all; }',
			'.wua-inline-actions { display: inline-flex; align-items: center; gap: 2px; flex-shrink: 0; }',

			/* 按钮体系：黑白灰为主，仅主操作与急停有语义强调 */
			'.wua-actions { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }',
			'.wua-actions-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }',
			'.wua-btn { display: inline-flex; align-items: center; justify-content: center; height: 32px; padding: 0 14px; font-size: 13px; font-weight: 500; border-radius: 7px; cursor: pointer; border: 1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.24)); background: var(--dsw-alias-bg-layer-2, transparent); color: var(--dsw-alias-label-primary, #fff); transition: opacity 120ms ease, background-color 120ms ease, border-color 120ms ease, color 120ms ease; white-space: nowrap; }',
			'.wua-btn:hover:not(:disabled) { border-color: var(--dsw-alias-label-secondary, #888); }',
			'.wua-btn:disabled { opacity: 0.45; cursor: not-allowed; }',
			'.wua-btn.primary { border-color: transparent; background: var(--dsw-alias-label-primary, #f9fafb); color: var(--dsw-alias-bg-base, #151517); }',
			'.wua-btn.primary:hover:not(:disabled) { opacity: 0.88; }',
			'.wua-btn.danger { border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #f25a5a) 36%, transparent); background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #f25a5a) 14%, transparent); color: var(--dsw-alias-state-error-primary, #f25a5a); }',
			'.wua-btn.danger:hover:not(:disabled) { background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #f25a5a) 22%, transparent); border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #f25a5a) 55%, transparent); }',
			'.wua-btn.ghost { background: transparent; border-color: var(--dsw-alias-border-l1, rgba(128,128,128,0.2)); color: var(--dsw-alias-label-secondary, #aaa); font-weight: 400; }',
			'.wua-btn.ghost:hover:not(:disabled) { color: var(--dsw-alias-label-primary, #fff); border-color: var(--dsw-alias-border-l2, rgba(128,128,128,0.34)); }',
			'.wua-btn.ghost-danger { background: transparent; border-color: transparent; color: var(--dsw-alias-label-secondary, #999); font-weight: 400; padding: 0 8px; }',
			'.wua-btn.ghost-danger:hover:not(:disabled) { color: var(--dsw-alias-state-error-primary, #f25a5a); }',
			'.wua-link-btn { height: 24px; padding: 0 7px; border: 0; border-radius: 5px; background: transparent; color: var(--dsw-alias-label-secondary, #999); font-size: 12px; cursor: pointer; transition: background-color 120ms ease, color 120ms ease; }',
			'.wua-link-btn:hover:not(:disabled) { color: var(--dsw-alias-label-primary, #fff); background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.14)); }',
			'.wua-link-btn:disabled { opacity: 0.45; cursor: not-allowed; }',

			/* 反馈提示与克制告警 */
			'.wua-callout { margin: 0; padding: 9px 12px; border-radius: 8px; font-size: 12px; line-height: 1.55; color: var(--dsw-alias-state-warn-primary, #f59e0b); background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #f59e0b) 9%, transparent); border: 1px solid color-mix(in srgb, var(--dsw-alias-state-warn-primary, #f59e0b) 24%, transparent); }',
			'.wua-msg { margin: 0; font-size: 12px; line-height: 1.5; color: var(--dsw-alias-state-success-primary, #22c55e); }',
			'.wua-err { margin: 0; font-size: 12px; line-height: 1.5; color: var(--dsw-alias-state-error-primary, #f25a5a); }',
			'.wua-footnote { margin: 0; font-size: 12px; line-height: 1.6; color: var(--dsw-alias-label-tertiary, #777); }',

			/* 配置代码卡片 */
			'.wua-code-card { border-radius: 10px; overflow: hidden; background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.08)); border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.14)); }',
			'.wua-code-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 7px 10px; border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.12)); }',
			'.wua-code-tabs { display: flex; align-items: center; gap: 2px; flex-wrap: wrap; }',
			'.wua-code-tab { height: 24px; padding: 0 9px; border: 0; border-radius: 5px; background: transparent; color: var(--dsw-alias-label-secondary, #888); font-size: 12px; cursor: pointer; }',
			'.wua-code-tab:hover { color: var(--dsw-alias-label-primary, #fff); }',
			'.wua-code-tab.active { background: var(--dsw-alias-bg-layer-1, rgba(0,0,0,0.22)); color: var(--dsw-alias-label-primary, #fff); font-weight: 500; }',
			'.wua-pre { margin: 0; padding: 12px 14px; max-height: 260px; font-size: 12px; line-height: 1.55; overflow: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: var(--dsw-alias-label-primary, #e5e7eb); white-space: pre; }',

			/* 审计记录列表 */
			'.wua-audit-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }',
			'.wua-audit-item { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 10px 14px; }',
			'.wua-audit-item + .wua-audit-item { border-top: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.12)); }',
			'.wua-audit-left { display: flex; flex-direction: column; gap: 2px; min-width: 0; }',
			'.wua-audit-title { display: flex; align-items: baseline; gap: 8px; font-size: 13px; color: var(--dsw-alias-label-primary, #fff); }',
			'.wua-audit-user { font-size: 12px; color: var(--dsw-alias-state-business-primary, #60a5fa); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }',
			'.wua-audit-detail { font-size: 12px; color: var(--dsw-alias-label-secondary, #888); word-break: break-all; }',
			'.wua-audit-right { display: flex; flex-direction: column; align-items: flex-end; gap: 2px; flex-shrink: 0; }',
			'.wua-audit-time { font-size: 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: var(--dsw-alias-label-secondary, #888); }',
			'.wua-audit-ip { font-size: 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: var(--dsw-alias-label-tertiary, #777); }',
			'.wua-empty { margin: 0; padding: 20px 14px; text-align: center; font-size: 12px; color: var(--dsw-alias-label-tertiary, #777); }',

			/* 桌面端全屏密码验证遮罩（风格与登录页、设置面板完全统一） */
			'.wua-guard { position: fixed; inset: 0; z-index: 2147483000; display: flex; align-items: center; justify-content: center; padding: 24px; background: var(--dsw-alias-bg-base, #151517); color: var(--dsw-alias-label-primary, #f9fafb); font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }',
			'.wua-guard *, .wua-guard *::before, .wua-guard *::after { box-sizing: border-box; }',
			'.wua-guard-card { width: 100%; max-width: 360px; display: flex; flex-direction: column; gap: 14px; padding: 28px 24px; border-radius: 12px; background: var(--dsw-alias-bg-layer-1, #232324); border: 1px solid var(--dsw-alias-border-l1, rgba(255,255,255,0.08)); box-shadow: 0 20px 56px rgba(0,0,0,0.42); }',
			'.wua-guard-head { display: flex; flex-direction: column; gap: 4px; }',
			'.wua-guard-title { margin: 0; font-size: 17px; font-weight: 600; color: var(--dsw-alias-label-primary, #f9fafb); }',
			'.wua-guard-sub { margin: 0; font-size: 12px; line-height: 1.55; color: var(--dsw-alias-label-secondary, #a1a6ac); }',
			'.wua-guard-form { display: flex; flex-direction: column; gap: 12px; }',
			'.wua-guard-submit { width: 100%; height: 36px; margin-top: 2px; border: 0; border-radius: 8px; background: var(--dsw-alias-label-primary, #f9fafb); color: var(--dsw-alias-bg-base, #151517); font-size: 13px; font-weight: 500; cursor: pointer; transition: opacity 120ms ease; }',
			'.wua-guard-submit:hover:not(:disabled) { opacity: 0.88; }',
			'.wua-guard-submit:disabled { opacity: 0.5; cursor: not-allowed; }',
			'.wua-guard-err { margin: 0; font-size: 12px; color: var(--dsw-alias-state-error-primary, #f25a5a); }',
			'.wua-guard-err:empty { display: none; }',
			'.wua-guard-note { margin: 0; padding-top: 12px; border-top: 1px solid var(--dsw-alias-border-l1, rgba(255,255,255,0.07)); font-size: 12px; line-height: 1.55; color: var(--dsw-alias-label-tertiary, #7d828a); }',

			/* 窄屏适配 */
			'@media (max-width: 520px) {',
			'  .wua-seg { width: 100%; }',
			'  .wua-seg-btn { flex: 1; justify-content: center; }',
			'  .wua-cols2, .wua-port-grid { grid-template-columns: 1fr; }',
			'  .wua-audit-item { flex-direction: column; gap: 4px; }',
			'  .wua-audit-right { align-items: flex-start; flex-direction: row; gap: 10px; }',
			'}',
		].join('\n');

		function copyText(text) {
			if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
				return navigator.clipboard.writeText(text).then(() => true).catch(() => fallbackCopy(text));
			}
			return Promise.resolve(fallbackCopy(text));
		}

		function fallbackCopy(text) {
			try {
				const ta = document.createElement('textarea');
				ta.value = text;
				ta.style.position = 'fixed';
				ta.style.opacity = '0';
				document.body.appendChild(ta);
				ta.focus();
				ta.select();
				const ok = document.execCommand('copy');
				document.body.removeChild(ta);
				return Boolean(ok);
			} catch (e) {
				return false;
			}
		}

		function buildProxySnippet(kind, opts) {
			const domain = opts.domain || 'dsh.example.com';
			const port = opts.port || 3081;
			const targetHost = opts.targetHost || '127.0.0.1';
			const secret = opts.secret || '<你的反代共享密钥>';
			const useSecret = Boolean(opts.requireSecret);
			const protoHeader = opts.requireHttps ? 'https' : '$scheme';

			if (kind === 'nginx') {
				const lines = [
					'server {',
					'    listen 443 ssl http2;',
					`    server_name ${domain};`,
					'    # ssl_certificate     /path/to/fullchain.pem;',
					'    # ssl_certificate_key /path/to/privkey.pem;',
					'',
					'    location / {',
					`        proxy_pass http://${targetHost}:${port};`,
					'        proxy_http_version 1.1;',
					'        proxy_set_header Upgrade $http_upgrade;',
					'        proxy_set_header Connection "upgrade";',
					'        proxy_set_header Host $host;',
					'        proxy_set_header X-Real-IP $remote_addr;',
					'        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
					`        proxy_set_header X-Forwarded-Proto ${protoHeader};`,
				];
				if (useSecret) lines.push(`        proxy_set_header X-DSH-Proxy-Secret "${secret}";`);
				lines.push('        proxy_buffering off;', '        proxy_read_timeout 3600s;', '    }', '}');
				return lines.join('\n');
			}
			if (kind === 'caddy') {
				const lines = [
					`${domain} {`,
					`    reverse_proxy http://${targetHost}:${port} {`,
					'        flush_interval -1',
					'        header_up X-Forwarded-Proto {scheme}',
				];
				if (useSecret) lines.push(`        header_up X-DSH-Proxy-Secret "${secret}"`);
				lines.push('    }', '}');
				return lines.join('\n');
			}
			if (kind === 'frp') {
				const lines = [
					'[[proxies]]',
					'name = "dsh-webui"',
					'type = "http"',
					'localIP = "127.0.0.1"',
					`localPort = ${port}`,
					`customDomains = ["${domain}"]`,
					'requestHeaders.set.X-Forwarded-Proto = "https"',
				];
				if (useSecret) lines.push(`requestHeaders.set.X-DSH-Proxy-Secret = "${secret}"`);
				return lines.join('\n');
			}
			const lines = [
				'# cloudflared config.yml（同机部署时来源 IP 留空，网关仅绑 127.0.0.1）',
				'ingress:',
				`  - hostname: ${domain}`,
				`    service: http://127.0.0.1:${port}`,
				'  - service: http_status:404',
			];
			if (useSecret) {
				lines.push(
					'',
					'# Cloudflare Transform Rules → Modify Request Header:',
					`#   Hostname equals "${domain}"`,
					'#   Set static: X-DSH-Proxy-Secret',
					`#   Value: ${secret}`,
				);
			}
			return lines.join('\n');
		}

		function apply(ctx) {
			const styleEl = document.createElement('style');
			styleEl.setAttribute('data-plugin', 'dsh-webui-auth');
			styleEl.textContent = CSS;
			document.head.appendChild(styleEl);
			ctx.effect(() => () => {
				if (styleEl.parentNode !== null) styleEl.parentNode.removeChild(styleEl);
			}, 'dsh-webui-auth: styles');

			function api(path, body) {
				const opts = body === undefined
					? {}
					: { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
				return fetch(path, opts).then((r) => {
					if (r.status === 401) {
						location.href = '/dsh-webui-auth/login';
						return { ok: false, error: 'unauthorized' };
					}
					return r.json();
				});
			}

			// ---------------- 桌面端身份验证守卫（主动登出 / 过期 / 关闭原生令牌） ----------------
			const GUARD_ID = 'dsh-wua-guard';
			const STORAGE_SESSION = 'dsh-webui-auth.session';
			const STORAGE_REAUTH = 'dsh-webui-auth.reauth';
			const STORAGE_BOUND = 'dsh-webui-auth.bound';
			const STORAGE_NATIVE_OFF = 'dsh-webui-auth.native-off';
			const TOKEN_RE = /^[0-9a-f]{48}$/;
			const GUARD_FAILOPEN_MS = 10000;
			const isDesktopEnv = (typeof location !== 'undefined' && location.protocol === 'dsh-app:')
				|| (typeof navigator !== 'undefined' && /@deepseek-ai\/dsh-desktop\/|DSHDesktop\//i.test(navigator.userAgent || ''));

			function getStorage(kind) {
				try {
					const s = window[kind];
					if (!s) return null;
					s.setItem('dsh-webui-auth.probe', '1');
					s.removeItem('dsh-webui-auth.probe');
					return s;
				} catch (e) {
					return null;
				}
			}

			function readStoredSession() {
				for (const kind of ['localStorage', 'sessionStorage']) {
					const store = getStorage(kind);
					if (!store) continue;
					try {
						const raw = store.getItem(STORAGE_SESSION);
						if (!raw) continue;
						const parsed = JSON.parse(raw);
						if (!parsed || !TOKEN_RE.test(String(parsed.token || ''))) {
							store.removeItem(STORAGE_SESSION);
							continue;
						}
						if (typeof parsed.expiresAt === 'number' && parsed.expiresAt > 0 && parsed.expiresAt <= Date.now()) {
							store.removeItem(STORAGE_SESSION);
							continue;
						}
						return {
							token: String(parsed.token),
							ttl: typeof parsed.ttl === 'number' ? parsed.ttl : 0,
							expiresAt: typeof parsed.expiresAt === 'number' ? parsed.expiresAt : 0,
						};
					} catch (e) { /* ignore malformed */ }
				}
				return null;
			}

			function writeStoredSession(token, ttl, expiresAt) {
				if (!TOKEN_RE.test(String(token || ''))) return;
				for (const kind of ['localStorage', 'sessionStorage']) {
					const st = getStorage(kind);
					if (st) { try { st.removeItem(STORAGE_SESSION); } catch (e) { /* ignore */ } }
				}
				const target = getStorage(ttl > 0 ? 'localStorage' : 'sessionStorage');
				if (target) {
					try {
						const exp = (typeof expiresAt === 'number' && expiresAt > 0)
							? expiresAt
							: (ttl > 0 ? Date.now() + ttl * 3600 * 1000 : 0);
						target.setItem(STORAGE_SESSION, JSON.stringify({ token, ttl: Number(ttl) || 0, expiresAt: exp }));
					} catch (e) { /* ignore */ }
				}
				const ls = getStorage('localStorage');
				if (ls) {
					try {
						ls.setItem(STORAGE_BOUND, '1');
						ls.removeItem(STORAGE_REAUTH);
					} catch (e) { /* ignore */ }
				}
			}

			function clearStoredSession() {
				for (const kind of ['localStorage', 'sessionStorage']) {
					const st = getStorage(kind);
					if (st) { try { st.removeItem(STORAGE_SESSION); } catch (e) { /* ignore */ } }
				}
			}

			function readReauthFlag() {
				const ls = getStorage('localStorage');
				if (!ls) return null;
				try {
					const v = ls.getItem(STORAGE_REAUTH);
					return (v === 'logout' || v === 'expired') ? v : null;
				} catch (e) {
					return null;
				}
			}

			function writeReauthFlag(reason) {
				const ls = getStorage('localStorage');
				if (!ls) return;
				try { ls.setItem(STORAGE_REAUTH, reason === 'expired' ? 'expired' : 'logout'); } catch (e) { /* ignore */ }
			}

			function hasBoundFlag() {
				const ls = getStorage('localStorage');
				if (!ls) return false;
				try { return ls.getItem(STORAGE_BOUND) === '1'; } catch (e) { return false; }
			}

			function hasNativeOffFlag() {
				const ls = getStorage('localStorage');
				if (!ls) return false;
				try { return ls.getItem(STORAGE_NATIVE_OFF) === '1'; } catch (e) { return false; }
			}

			function syncNativeOffFlag(allowNative) {
				const ls = getStorage('localStorage');
				if (!ls) return;
				try {
					if (allowNative === false) ls.setItem(STORAGE_NATIVE_OFF, '1');
					else ls.removeItem(STORAGE_NATIVE_OFF);
				} catch (e) { /* ignore */ }
			}

			function clearAllDesktopAuthState() {
				clearStoredSession();
				const ls = getStorage('localStorage');
				if (ls) {
					try {
						ls.removeItem(STORAGE_REAUTH);
						ls.removeItem(STORAGE_BOUND);
						ls.removeItem(STORAGE_NATIVE_OFF);
					} catch (e) { /* ignore */ }
				}
			}

			function guardFetch(path, body) {
				const opts = body === undefined
					? {}
					: { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
				const req = fetch(path, opts).then((r) => r.json().catch(() => null)).catch(() => null);
				const timeout = new Promise((resolve) => setTimeout(() => resolve(null), GUARD_FAILOPEN_MS));
				return Promise.race([req, timeout]);
			}

			let guardEl = null;
			let guardParts = null;
			let guardTimer = null;
			let cachedUsername = '';

			function stopGuardTimer() {
				if (guardTimer !== null) {
					clearInterval(guardTimer);
					guardTimer = null;
				}
			}

			function hideGuard() {
				if (guardEl !== null && guardEl.parentNode !== null) guardEl.parentNode.removeChild(guardEl);
				guardEl = null;
				guardParts = null;
			}

			function guardReasonText(reason) {
				if (reason === 'logout') return '已退出登录，请验证账号密码后继续使用。';
				if (reason === 'expired') return '登录会话已过期，请重新验证账号密码。';
				if (reason === 'native-disabled') return '已关闭原生令牌登录，请使用账号密码验证。';
				return '此界面已启用身份认证，请验证账号密码。';
			}

			function showGuard(reason, errText) {
				stopGuardTimer();
				if (guardEl === null) {
					const el = document.createElement('div');
					el.id = GUARD_ID;
					el.className = 'wua-guard';
					el.innerHTML = [
						'<div class="wua-guard-card">',
						'  <div class="wua-guard-head">',
						'    <h1 class="wua-guard-title">DSH WebUI</h1>',
						'    <p class="wua-guard-sub" id="wua-guard-sub"></p>',
						'  </div>',
						'  <form class="wua-guard-form" id="wua-guard-form">',
						'    <div class="wua-field">',
						'      <label class="wua-label" for="wua-guard-user">用户名</label>',
						'      <input class="wua-input" id="wua-guard-user" type="text" autocomplete="username" spellcheck="false">',
						'    </div>',
						'    <div class="wua-field">',
						'      <label class="wua-label" for="wua-guard-pass">密码</label>',
						'      <input class="wua-input" id="wua-guard-pass" type="password" autocomplete="current-password">',
						'    </div>',
						'    <p class="wua-guard-err" id="wua-guard-err"></p>',
						'    <button class="wua-guard-submit" id="wua-guard-submit" type="submit">验证并登录</button>',
						'  </form>',
						'  <p class="wua-guard-note">忘记密码：删除插件数据目录的 dsh-webui-auth.json 后重启 DSH 即可重置。</p>',
						'</div>',
					].join('');
					document.body.appendChild(el);
					const form = el.querySelector('#wua-guard-form');
					const sub = el.querySelector('#wua-guard-sub');
					const user = el.querySelector('#wua-guard-user');
					const pass = el.querySelector('#wua-guard-pass');
					const err = el.querySelector('#wua-guard-err');
					const submit = el.querySelector('#wua-guard-submit');
					if (cachedUsername) user.value = cachedUsername;
					form.addEventListener('submit', (ev) => {
						ev.preventDefault();
						submitGuardLogin(user.value.trim(), pass.value);
					});
					guardEl = el;
					guardParts = {
						sub,
						user,
						pass,
						err,
						submit,
						setBusy(b) {
							submit.disabled = Boolean(b);
							submit.textContent = b ? '验证中…' : '验证并登录';
						},
					};
					setTimeout(() => { try { (user.value ? pass : user).focus(); } catch (e) { /* ignore */ } }, 30);
				}
				if (guardParts !== null) {
					guardParts.sub.textContent = guardReasonText(reason);
					guardParts.err.textContent = errText || '';
					guardParts.pass.value = '';
					guardParts.setBusy(false);
					if (cachedUsername && !guardParts.user.value) guardParts.user.value = cachedUsername;
				}
			}

			async function verifyServerSession(token) {
				const r = await guardFetch('/dsh-webui-auth/session-verify', { token });
				if (r === null) return 'unknown';
				return r.ok === true ? 'valid' : 'invalid';
			}

			function startGuardTimer() {
				if (guardTimer !== null || !isDesktopEnv) return;
				guardTimer = setInterval(async () => {
					if (guardEl !== null) return;
					const stored = readStoredSession();
					if (stored === null) {
						if (hasBoundFlag() || readReauthFlag() !== null) {
							writeReauthFlag('expired');
							showGuard('expired');
						}
						return;
					}
					if (stored.expiresAt > 0 && stored.expiresAt <= Date.now()) {
						clearStoredSession();
						writeReauthFlag('expired');
						showGuard('expired');
						return;
					}
					const verdict = await verifyServerSession(stored.token);
					if (verdict === 'invalid') {
						clearStoredSession();
						writeReauthFlag('expired');
						showGuard('expired');
					}
				}, 30000);
			}

			async function submitGuardLogin(u, p) {
				if (guardParts === null) return;
				if (!u || !p) {
					guardParts.err.textContent = '请输入用户名和密码';
					return;
				}
				guardParts.setBusy(true);
				guardParts.err.textContent = '';
				const r = await guardFetch('/dsh-webui-auth/login', { username: u, password: p });
				if (r && r.ok === true) {
					if (typeof r.clientToken === 'string' && TOKEN_RE.test(r.clientToken)) {
						writeStoredSession(r.clientToken, typeof r.clientTtl === 'number' ? r.clientTtl : 0, r.clientExpiresAt);
					} else {
						const ls = getStorage('localStorage');
						if (ls) { try { ls.removeItem(STORAGE_REAUTH); } catch (e) { /* ignore */ } }
					}
					hideGuard();
					startGuardTimer();
					return;
				}
				if (r && r.ok === false && r.error === 'not-configured') {
					clearAllDesktopAuthState();
					hideGuard();
					return;
				}
				guardParts.setBusy(false);
				if (r && r.error === 'rate-limited') guardParts.err.textContent = '尝试次数过多，请一分钟后重试';
				else if (r && r.error === 'invalid') guardParts.err.textContent = '用户名或密码错误';
				else guardParts.err.textContent = '验证失败，无法连接认证服务';
			}

			async function armDesktopGuard() {
				if (!isDesktopEnv) return;
				const initialReauth = readReauthFlag();
				const initialStored = readStoredSession();
				const initialBound = hasBoundFlag();
				const initialNativeOff = hasNativeOffFlag();
				const provisionalLock = initialReauth !== null || (initialBound && initialStored === null) || (initialNativeOff && initialStored === null);
				if (provisionalLock) {
					showGuard(initialReauth || (initialBound ? 'expired' : 'native-disabled'));
				}

				const st = await guardFetch('/dsh-webui-auth/status');
				if (!st) {
					// 认证服务不可达且非主动登出时放行，避免异常时锁死桌面端
					if (initialReauth !== 'logout') hideGuard();
					return;
				}
				if (st.enabled !== true) {
					clearAllDesktopAuthState();
					hideGuard();
					return;
				}
				syncNativeOffFlag(st.allowNativeToken);
				if (typeof st.username === 'string' && st.username) {
					cachedUsername = st.username;
					if (guardParts && !guardParts.user.value) guardParts.user.value = cachedUsername;
				}

				// 1) 用户主动登出（本地标记或服务端记录）：无论是否启用原生令牌，必须重新输入账号密码
				if (initialReauth === 'logout' || st.desktopReauthReason === 'logout') {
					clearStoredSession();
					writeReauthFlag('logout');
					showGuard('logout');
					return;
				}
				// 2) 持有本地密码会话令牌：向服务端校验是否有效/未过期
				if (initialStored !== null) {
					const verdict = await verifyServerSession(initialStored.token);
					if (verdict === 'valid' || verdict === 'unknown') {
						hideGuard();
						startGuardTimer();
						return;
					}
					clearStoredSession();
					writeReauthFlag('expired');
					showGuard('expired');
					return;
				}
				// 3) 曾登录过密码会话但令牌已失效（如 ttl=0 重启或已过期）：无论是否启用原生令牌，必须重验
				if (initialReauth === 'expired' || st.desktopReauthReason === 'expired' || initialBound) {
					writeReauthFlag('expired');
					showGuard('expired');
					return;
				}
				// 4) 关闭了 DSH 原生令牌登录：首次启动也必须通过账号密码验证
				if (st.allowNativeToken === false) {
					showGuard('native-disabled');
					return;
				}
				hideGuard();
			}

			ctx.effect(() => () => {
				stopGuardTimer();
				hideGuard();
			}, 'dsh-webui-auth: desktop guard');
			if (isDesktopEnv) {
				void armDesktopGuard();
			}

			function Switch(props) {
				return react.createElement('button', {
					type: 'button',
					role: 'switch',
					'aria-checked': Boolean(props.checked),
					className: props.checked ? 'wua-switch on' : 'wua-switch',
					disabled: Boolean(props.disabled),
					onClick: () => { if (!props.disabled && props.onChange) props.onChange(!props.checked); },
				});
			}

			// ---------------- 设置页主体（三段式：账号密码 / 反代网关 / 安全记录） ----------------
			let loadedOnce = false;
			function AuthSettings() {
				const [tab, setTab] = react.useState('auth');

				// 账号认证状态
				const [status, setStatus] = react.useState(null);
				const [username, setUsername] = react.useState('');
				const [password, setPassword] = react.useState('');
				const [confirm, setConfirm] = react.useState('');
				const [current, setCurrent] = react.useState('');
				const [ttl, setTtl] = react.useState('12');
				const [allowNativeToken, setAllowNativeToken] = react.useState(true);
				const [msg, setMsg] = react.useState(null);
				const [busy, setBusy] = react.useState(false);

				// 反代网关状态（提升至顶层，切换页签不丢输入且顶部导航实时显示绿点）
				const [proxyInfo, setProxyInfo] = react.useState(null);
				const [proxyPort, setProxyPort] = react.useState('3081');
				const [bindHost, setBindHost] = react.useState('auto');
				const [domainsText, setDomainsText] = react.useState('');
				const [ipsText, setIpsText] = react.useState('');
				const [requireSecret, setRequireSecret] = react.useState(true);
				const [requireHttps, setRequireHttps] = react.useState(true);
				const [autoStart, setAutoStart] = react.useState(false);
				const [showSecret, setShowSecret] = react.useState(false);
				const [showSnippets, setShowSnippets] = react.useState(false);
				const [snippetTab, setSnippetTab] = react.useState('nginx');
				const [proxyBusy, setProxyBusy] = react.useState(false);
				const [proxyMsg, setProxyMsg] = react.useState(null);
				const proxySyncedRef = react.useRef(false);

				// 审计记录
				const [audit, setAudit] = react.useState(null);

				const applyProxyPayload = (data, syncForm) => {
					if (!data || !data.ok) return;
					setProxyInfo(data);
					if (syncForm && data.config) {
						setProxyPort(String(data.config.port || 3081));
						setBindHost(data.config.bindHost || 'auto');
						setDomainsText((data.config.allowedDomains || []).join('\n'));
						setIpsText((data.config.allowedProxyIps || []).join('\n'));
						setRequireSecret(Boolean(data.config.requireSecret));
						setRequireHttps(Boolean(data.config.requireHttps));
						setAutoStart(Boolean(data.config.autoStart));
						proxySyncedRef.current = true;
					}
				};

				const loadProxyStatus = (syncForm) => api('/dsh-webui-auth/proxy/status').then((d) => {
					if (d && d.ok) applyProxyPayload(d, syncForm);
				}).catch(() => { /* ignore */ });

				const refreshAudit = () => api('/dsh-webui-auth/audit?limit=12').then((r) => {
					if (r && r.ok && Array.isArray(r.entries)) setAudit(r.entries);
				}).catch(() => { /* ignore */ });

				react.useEffect(() => {
					let alive = true;
					api('/dsh-webui-auth/status').then((s) => {
						if (!alive || !s || s.error) return;
						setStatus(s);
						setTtl(String(typeof s.ttl === 'number' ? s.ttl : 12));
						setAllowNativeToken(s.allowNativeToken !== false);
						if (typeof s.username === 'string' && s.username) cachedUsername = s.username;
						if (!loadedOnce) {
							loadedOnce = true;
							setUsername(s.username || '');
						}
					}).catch(() => { /* ignore */ });
					api('/dsh-webui-auth/proxy/status').then((d) => {
						if (alive && d && d.ok) applyProxyPayload(d, true);
					}).catch(() => { /* ignore */ });
					api('/dsh-webui-auth/audit?limit=12').then((r) => {
						if (alive && r && r.ok && Array.isArray(r.entries)) setAudit(r.entries);
					}).catch(() => { /* ignore */ });
					return () => { alive = false; };
				}, []);

				const enabled = Boolean(status && status.enabled);
				const supported = !(status && status.supported === false);
				const proxyRunning = Boolean(proxyInfo && proxyInfo.status && proxyInfo.status.running);

				// ---------------- 账号认证交互 ----------------
				const SPECIAL_CHARS = /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]/;
				function checkPassword(p) {
					if (!p || p.length < 8) return { ok: false, text: '密码至少需要 8 位' };
					if (!/[a-z]/.test(p)) return { ok: false, text: '密码必须包含小写字母' };
					if (!/[A-Z]/.test(p)) return { ok: false, text: '密码必须包含大写字母' };
					if (!/[0-9]/.test(p)) return { ok: false, text: '密码必须包含数字' };
					if (!SPECIAL_CHARS.test(p)) return { ok: false, text: '密码必须包含特殊符号（如 !@#$%^&*）' };
					return { ok: true, text: '' };
				}

				const onSaveAuth = () => {
					if (busy) return;
					const name = username.trim();
					if (!/^[A-Za-z0-9_-]{3,32}$/.test(name)) {
						setMsg({ kind: 'err', text: '用户名需为 3–32 位字母、数字、下划线或连字符' });
						return;
					}
					if (!(enabled && !password)) {
						const st = checkPassword(password);
						if (!st.ok) {
							setMsg({ kind: 'err', text: st.text });
							return;
						}
					}
					if (password !== confirm) {
						setMsg({ kind: 'err', text: '两次输入的密码不一致' });
						return;
					}
					if (enabled && !current) {
						setMsg({ kind: 'err', text: '修改认证信息需要输入当前密码' });
						return;
					}
					setBusy(true);
					setMsg(null);
					const storedDesktop = isDesktopEnv ? readStoredSession() : null;
					api('/dsh-webui-auth/configure', {
						username: name,
						password,
						current,
						ttl: Number(ttl),
						allowNativeToken,
						clientToken: storedDesktop ? storedDesktop.token : undefined,
					}).then((r) => {
						setBusy(false);
						if (r && r.ok) {
							if (isDesktopEnv) {
								syncNativeOffFlag(r.allowNativeToken !== false);
								if (typeof r.clientToken === 'string' && TOKEN_RE.test(r.clientToken)) {
									writeStoredSession(r.clientToken, typeof r.clientTtl === 'number' ? r.clientTtl : Number(ttl), r.clientExpiresAt);
									startGuardTimer();
								}
							}
							setMsg({ kind: 'ok', text: enabled ? '已保存，其他已登录会话已吊销。' : '已启用密码认证。' });
							setPassword('');
							setConfirm('');
							setCurrent('');
							api('/dsh-webui-auth/status').then((s) => {
								if (s && !s.error) {
									setStatus(s);
									setAllowNativeToken(s.allowNativeToken !== false);
								}
							});
							loadProxyStatus(false);
							refreshAudit();
						} else if (r && r.error === 'current-invalid') {
							setMsg({ kind: 'err', text: '当前密码不正确' });
						} else if (r && r.error === 'weak-password') {
							setMsg({ kind: 'err', text: '密码需至少 8 位，包含大小写字母、数字和特殊符号' });
						} else if (r && r.error === 'username-invalid') {
							setMsg({ kind: 'err', text: '用户名需为 3–32 位字母、数字、下划线或连字符' });
						} else if (r && r.error === 'legacy-hash') {
							setMsg({ kind: 'err', text: '旧版凭据哈希需填写新密码后保存' });
						} else if (r && r.error === 'unsupported-core') {
							setMsg({ kind: 'err', text: '当前 DSH 版本过低，需 >= 0.3.0-rc.1' });
						} else {
							setMsg({ kind: 'err', text: (r && typeof r.error === 'string') ? ('保存失败：' + r.error) : '保存失败，请检查输入' });
						}
					}).catch(() => {
						setBusy(false);
						setMsg({ kind: 'err', text: '无法连接认证服务' });
					});
				};

				const onDisableAuth = () => {
					if (busy) return;
					if (!current) {
						setMsg({ kind: 'err', text: '请先输入当前密码以禁用认证' });
						return;
					}
					setBusy(true);
					setMsg(null);
					api('/dsh-webui-auth/disable', { current }).then((r) => {
						setBusy(false);
						if (r && r.ok) {
							if (isDesktopEnv) {
								clearAllDesktopAuthState();
								stopGuardTimer();
							}
							setMsg({ kind: 'ok', text: r.proxyStopped ? '已禁用密码认证并自动关闭反代端口。' : '已禁用密码认证，改由原生令牌接管。' });
							setCurrent('');
							api('/dsh-webui-auth/status').then((s) => {
								if (s && !s.error) {
									setStatus(s);
									setAllowNativeToken(s.allowNativeToken !== false);
								}
							});
							loadProxyStatus(false);
							refreshAudit();
						} else {
							setMsg({ kind: 'err', text: '当前密码不正确' });
						}
					}).catch(() => {
						setBusy(false);
						setMsg({ kind: 'err', text: '无法连接认证服务' });
					});
				};

				const onLogout = () => {
					if (busy) return;
					setBusy(true);
					const stored = isDesktopEnv ? readStoredSession() : null;
					api('/dsh-webui-auth/logout', stored ? { token: stored.token } : {}).then(() => {
						if (isDesktopEnv) {
							setBusy(false);
							clearStoredSession();
							writeReauthFlag('logout');
							showGuard('logout');
						} else {
							location.href = '/dsh-webui-auth/login?reason=logout';
						}
					}).catch(() => {
						setBusy(false);
						if (isDesktopEnv) {
							clearStoredSession();
							writeReauthFlag('logout');
							showGuard('logout');
						} else {
							setMsg({ kind: 'err', text: '退出失败，无法连接认证服务' });
						}
					});
				};

				// ---------------- 反代网关交互 ----------------
				const collectProxyBody = () => ({
					port: Number(proxyPort),
					bindHost,
					allowedDomains: domainsText,
					allowedProxyIps: ipsText,
					requireSecret,
					requireHttps,
					autoStart,
				});

				const onStartProxy = () => {
					if (proxyBusy) return;
					setProxyBusy(true);
					setProxyMsg(null);
					api('/dsh-webui-auth/proxy/start', collectProxyBody()).then((r) => {
						setProxyBusy(false);
						if (r && r.ok) {
							applyProxyPayload(r, true);
							const st = r.status || {};
							setProxyMsg({ kind: 'ok', text: `已开启，正在监听 ${st.listenHost || r.effectiveBindHost}:${st.listenPort || proxyPort}` });
							refreshAudit();
						} else {
							setProxyMsg({ kind: 'err', text: (r && (r.message || r.error)) || '开启端口失败' });
						}
					}).catch(() => {
						setProxyBusy(false);
						setProxyMsg({ kind: 'err', text: '无法连接认证服务' });
					});
				};

				const onStopProxy = () => {
					if (proxyBusy) return;
					setProxyBusy(true);
					setProxyMsg(null);
					api('/dsh-webui-auth/proxy/stop', {}).then((r) => {
						setProxyBusy(false);
						if (r && r.ok) {
							applyProxyPayload(r, false);
							setProxyMsg({ kind: 'ok', text: r.disconnected ? '已触发远端急停，当前连接将断开。' : '反代端口已关闭，活跃连接已全部断开。' });
							refreshAudit();
						} else {
							setProxyMsg({ kind: 'err', text: (r && (r.message || r.error)) || '关闭端口失败' });
						}
					}).catch(() => {
						setProxyBusy(false);
						setProxyMsg({ kind: 'ok', text: '已触发关闭，连接已断开。' });
					});
				};

				const onSaveProxy = () => {
					if (proxyBusy) return;
					setProxyBusy(true);
					setProxyMsg(null);
					api('/dsh-webui-auth/proxy/configure', collectProxyBody()).then((r) => {
						setProxyBusy(false);
						if (r && r.ok) {
							applyProxyPayload(r, true);
							setProxyMsg({ kind: 'ok', text: (r.status && r.status.running) ? '配置已保存并热生效。' : '配置已保存。' });
							refreshAudit();
						} else {
							setProxyMsg({ kind: 'err', text: (r && (r.message || r.error)) || '保存配置失败' });
						}
					}).catch(() => {
						setProxyBusy(false);
						setProxyMsg({ kind: 'err', text: '无法连接认证服务' });
					});
				};

				const onRotateSecret = () => {
					if (proxyBusy) return;
					setProxyBusy(true);
					setProxyMsg(null);
					api('/dsh-webui-auth/proxy/rotate-secret', {}).then((r) => {
						setProxyBusy(false);
						if (r && r.ok && r.secret) {
							setProxyInfo((prev) => prev ? { ...prev, config: { ...prev.config, secret: r.secret } } : prev);
							setProxyMsg({ kind: 'ok', text: '密钥已轮换并立即生效，请同步更新反代请求头。' });
							refreshAudit();
						} else {
							setProxyMsg({ kind: 'err', text: (r && (r.message || r.error)) || '轮换密钥失败' });
						}
					}).catch(() => {
						setProxyBusy(false);
						setProxyMsg({ kind: 'err', text: '无法连接认证服务' });
					});
				};

				// ---------------- 渲染：页签 1 账号密码 ----------------
				function renderAuthTab() {
					const tokenCarrier = Boolean(status && status.carrier === 'token');
					return react.createElement('div', { className: 'wua-panel' },
						react.createElement('div', { className: 'wua-card' },
							react.createElement('div', { className: 'wua-hero-top' },
								react.createElement('div', { className: 'wua-hero-info' },
									react.createElement('div', { className: 'wua-hero-title' },
										status === null ? '读取状态中…' : (enabled ? '密码认证已启用' : '未启用密码认证'),
										enabled && status.username ? react.createElement('span', { className: 'wua-chip' }, status.username) : null,
									),
									react.createElement('p', { className: 'wua-hero-sub' },
										react.createElement('span', { className: enabled ? 'wua-dot on' : 'wua-dot' }),
										enabled
											? (status && status.allowNativeToken === false
												? '已关闭原生令牌登录，仅允许账号密码认证'
												: (tokenCarrier
													? '当前经原生令牌登录，主动登出或过期后须验证密码'
													: '与原生令牌并存，主动登出或会话过期后须重新验密'))
											: '当前由 DSH 原生令牌准入，设置账号后启用密码登录',
									),
								),
								enabled ? react.createElement('button', {
									type: 'button',
									className: 'wua-btn ghost',
									disabled: busy || status === null,
									onClick: onLogout,
								}, '退出登录') : null,
							),
						),
						!supported ? react.createElement('p', { className: 'wua-callout' },
							'当前 DSH 版本不支持 connection.authentication（需要 >= 0.3.0-rc.1），密码认证未激活。') : null,
						(status && status.sessionsPersisted === false) ? react.createElement('p', { className: 'wua-callout' },
							'会话持久化写入失败，DSH 重启后已登录设备需重新登录。') : null,
						react.createElement('div', { className: 'wua-cols2' },
							react.createElement('div', { className: 'wua-field' },
								react.createElement('div', { className: 'wua-label-row' },
									react.createElement('label', { className: 'wua-label' }, '用户名'),
									react.createElement('span', { className: 'wua-label-hint' }, '3–32 位'),
								),
								react.createElement('input', {
									className: 'wua-input',
									type: 'text',
									value: username,
									spellCheck: false,
									placeholder: 'admin',
									onChange: (e) => setUsername(e.target.value),
								}),
							),
							react.createElement('div', { className: 'wua-field' },
								react.createElement('label', { className: 'wua-label' }, '会话有效期'),
								react.createElement('select', {
									className: 'wua-select',
									value: ttl,
									disabled: busy || status === null,
									onChange: (e) => setTtl(e.target.value),
								},
									react.createElement('option', { key: '0', value: '0' }, '关闭浏览器后失效'),
									react.createElement('option', { key: '1', value: '1' }, '1 小时'),
									react.createElement('option', { key: '12', value: '12' }, '12 小时（默认）'),
									react.createElement('option', { key: '24', value: '24' }, '1 天'),
									react.createElement('option', { key: '72', value: '72' }, '3 天'),
								),
							),
						),
						react.createElement('div', { className: 'wua-cols2' },
							react.createElement('div', { className: 'wua-field' },
								react.createElement('label', { className: 'wua-label' }, enabled ? '新密码' : '密码'),
								react.createElement('input', {
									className: 'wua-input',
									type: 'password',
									value: password,
									placeholder: enabled ? '留空表示不修改' : '至少 8 位强密码',
									onChange: (e) => setPassword(e.target.value),
								}),
							),
							react.createElement('div', { className: 'wua-field' },
								react.createElement('label', { className: 'wua-label' }, '确认密码'),
								react.createElement('input', {
									className: 'wua-input',
									type: 'password',
									value: confirm,
									placeholder: '再次输入密码',
									onChange: (e) => setConfirm(e.target.value),
								}),
							),
						),
						react.createElement('div', { className: 'wua-list-card' },
							react.createElement('div', { className: 'wua-list-row' },
								react.createElement('div', { className: 'wua-list-main' },
									react.createElement('div', { className: 'wua-list-text' },
										react.createElement('span', { className: 'wua-list-title' }, '启用 DSH 原生令牌登录'),
										react.createElement('span', { className: 'wua-list-sub' }, '允许 ?token= 与扫码配对；主动登出或过期仍须验密'),
									),
									react.createElement(Switch, {
										checked: allowNativeToken,
										disabled: busy || status === null,
										onChange: setAllowNativeToken,
									}),
								),
							),
						),
						enabled ? react.createElement('div', { className: 'wua-field' },
							react.createElement('label', { className: 'wua-label' }, '当前密码'),
							react.createElement('input', {
								className: 'wua-input',
								type: 'password',
								value: current,
								placeholder: '修改账号密码、认证选项或禁用认证时需验证',
								onChange: (e) => setCurrent(e.target.value),
							}),
						) : null,
						msg ? react.createElement('p', { className: msg.kind === 'ok' ? 'wua-msg' : 'wua-err' }, msg.text) : null,
						react.createElement('div', { className: 'wua-actions' },
							react.createElement('button', {
								type: 'button',
								className: 'wua-btn primary',
								disabled: busy || status === null,
								onClick: onSaveAuth,
							}, busy ? '保存中…' : (enabled ? '保存更改' : '启用密码认证')),
							enabled ? react.createElement('button', {
								type: 'button',
								className: 'wua-btn ghost-danger',
								disabled: busy || status === null,
								onClick: onDisableAuth,
							}, '禁用认证') : null,
						),
						react.createElement('p', { className: 'wua-footnote' },
							'密码须 ≥ 8 位且包含大小写字母、数字与特殊符号；忘记密码可删除数据目录的 dsh-webui-auth.json 后重启重置。'),
					);
				}

				// ---------------- 渲染：页签 2 反代网关 ----------------
				function renderProxyTab() {
					const isLocal = Boolean(proxyInfo && proxyInfo.isLocalRequest);
					const secretVal = proxyInfo && proxyInfo.config ? proxyInfo.config.secret : null;
					const localIfaces = (proxyInfo && Array.isArray(proxyInfo.localInterfaces)) ? proxyInfo.localInterfaces : [];
					const st = (proxyInfo && proxyInfo.status) || {};
					const canStart = enabled && supported && isLocal && !proxyBusy && proxyInfo !== null;
					const canEdit = isLocal && !proxyBusy && proxyInfo !== null;

					const firstDomain = domainsText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)[0] || 'dsh.example.com';
					const hasRemoteIp = ipsText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean).length > 0;
					const snippetTargetHost = bindHost !== 'auto' && bindHost !== '0.0.0.0' && bindHost !== '::'
						? bindHost
						: (hasRemoteIp ? ((localIfaces[0] && localIfaces[0].address) || '<本机IP>') : '127.0.0.1');
					const snippetText = buildProxySnippet(snippetTab, {
						domain: firstDomain,
						port: Number(proxyPort) || 3081,
						targetHost: snippetTargetHost,
						secret: secretVal,
						requireSecret,
						requireHttps,
					});

					const noticeText = !enabled
						? '请先在「账号密码」页启用密码认证，再开启反代对外端口。'
						: (proxyInfo !== null && !isLocal)
							? '当前为远端反代会话，仅支持紧急关闭端口；开启端口、修改白名单及查看密钥请在本地访问操作。'
							: (proxyInfo && proxyInfo.hasPublicProxyIp)
								? '来源 IP 白名单包含公网地址，建议改用 WireGuard / Tailscale / FRP / Cloudflare Tunnel 加密通道。'
								: null;

					return react.createElement('div', { className: 'wua-panel' },
						react.createElement('div', { className: 'wua-card' },
							react.createElement('div', { className: 'wua-hero-top' },
								react.createElement('div', { className: 'wua-hero-info' },
									react.createElement('h3', { className: 'wua-hero-title' }, '反代接入端口'),
									react.createElement('p', { className: 'wua-hero-sub' },
										react.createElement('span', { className: proxyRunning ? 'wua-dot on' : 'wua-dot' }),
										proxyRunning
											? react.createElement('span', { className: 'wua-mono' },
												`${st.listenHost}:${st.listenPort} → ${(st.upstream || (proxyInfo && proxyInfo.upstream) || '127.0.0.1').replace(/^https?:\/\//, '')}`)
											: '未开启 · 仅允许本机回环访问',
									),
								),
								proxyRunning
									? react.createElement('button', {
										type: 'button',
										className: 'wua-btn danger',
										disabled: proxyBusy || proxyInfo === null,
										onClick: onStopProxy,
									}, proxyBusy ? '关闭中…' : '关闭端口')
									: react.createElement('button', {
										type: 'button',
										className: 'wua-btn primary',
										disabled: !canStart,
										onClick: onStartProxy,
									}, proxyBusy ? '开启中…' : '开启端口'),
							),
							proxyRunning ? react.createElement('div', { className: 'wua-metrics' },
								react.createElement('div', { className: 'wua-metrics-items' },
									react.createElement('span', { className: 'wua-metric' }, '在连', react.createElement('strong', null, String(st.activeConnections || 0))),
									react.createElement('span', { className: 'wua-metric' }, 'WebSocket', react.createElement('strong', null, String(st.activeWebSockets || 0))),
									react.createElement('span', { className: 'wua-metric' }, '已拦截', react.createElement('strong', null, String(st.blockedTotal || 0))),
								),
								react.createElement('button', {
									type: 'button',
									className: 'wua-link-btn',
									disabled: proxyBusy,
									onClick: () => loadProxyStatus(false),
								}, '刷新'),
							) : null,
						),
						noticeText ? react.createElement('p', { className: 'wua-callout' }, noticeText) : null,
						react.createElement('div', { className: 'wua-port-grid' },
							react.createElement('div', { className: 'wua-field' },
								react.createElement('label', { className: 'wua-label' }, '监听端口'),
								react.createElement('input', {
									className: 'wua-input wua-mono',
									type: 'number',
									min: 1024,
									max: 65535,
									value: proxyPort,
									disabled: !canEdit,
									onChange: (e) => setProxyPort(e.target.value),
								}),
							),
							react.createElement('div', { className: 'wua-field' },
								react.createElement('label', { className: 'wua-label' }, '监听网卡'),
								react.createElement('select', {
									className: 'wua-select',
									value: bindHost,
									disabled: !canEdit,
									onChange: (e) => setBindHost(e.target.value),
								},
									react.createElement('option', { key: 'auto', value: 'auto' }, '自动（推荐）'),
									react.createElement('option', { key: '127.0.0.1', value: '127.0.0.1' }, '仅本机 (127.0.0.1)'),
									localIfaces.map((iface) => react.createElement('option', {
										key: iface.address,
										value: iface.address,
									}, `${iface.name} (${iface.address})`)),
									react.createElement('option', { key: '0.0.0.0', value: '0.0.0.0' }, '全网卡 IPv4 (0.0.0.0)'),
									react.createElement('option', { key: '::', value: '::' }, '全网卡双栈 (::)'),
								),
							),
						),
						react.createElement('div', { className: 'wua-cols2' },
							react.createElement('div', { className: 'wua-field' },
								react.createElement('div', { className: 'wua-label-row' },
									react.createElement('label', { className: 'wua-label' }, '允许的反代域名 / Host'),
									react.createElement('span', { className: 'wua-label-hint' }, '每行一个，不含 *'),
								),
								react.createElement('textarea', {
									className: 'wua-textarea',
									rows: 2,
									value: domainsText,
									disabled: !canEdit,
									spellCheck: false,
									placeholder: 'dsh.example.com',
									onChange: (e) => setDomainsText(e.target.value),
								}),
							),
							react.createElement('div', { className: 'wua-field' },
								react.createElement('div', { className: 'wua-label-row' },
									react.createElement('label', { className: 'wua-label' }, '反代来源 IP / CIDR'),
									react.createElement('span', { className: 'wua-label-hint' }, '本机反代留空'),
								),
								react.createElement('textarea', {
									className: 'wua-textarea',
									rows: 2,
									value: ipsText,
									disabled: !canEdit,
									spellCheck: false,
									placeholder: '192.168.1.2\n100.64.0.0/10',
									onChange: (e) => setIpsText(e.target.value),
								}),
							),
						),
						react.createElement('div', { className: 'wua-list-card' },
							react.createElement('div', { className: 'wua-list-row' },
								react.createElement('div', { className: 'wua-list-main' },
									react.createElement('div', { className: 'wua-list-text' },
										react.createElement('span', { className: 'wua-list-title' }, '反代共享密钥校验'),
										react.createElement('span', { className: 'wua-list-meta' }, 'X-DSH-Proxy-Secret'),
									),
									react.createElement(Switch, { checked: requireSecret, disabled: !canEdit, onChange: setRequireSecret }),
								),
								requireSecret ? (
									isLocal && secretVal
										? react.createElement('div', { className: 'wua-secret-bar' },
											react.createElement('span', { className: showSecret ? 'wua-secret-text revealed' : 'wua-secret-text' },
												showSecret ? secretVal : (secretVal.slice(0, 10) + '••••••••••••' + secretVal.slice(-6))),
											react.createElement('div', { className: 'wua-inline-actions' },
												react.createElement('button', { type: 'button', className: 'wua-link-btn', onClick: () => setShowSecret((v) => !v) }, showSecret ? '隐藏' : '显示'),
												react.createElement('button', {
													type: 'button',
													className: 'wua-link-btn',
													onClick: () => copyText(secretVal).then((ok) => setProxyMsg({ kind: ok ? 'ok' : 'err', text: ok ? '已复制密钥。' : '复制失败，请展开后手动复制。' })),
												}, '复制'),
												react.createElement('button', { type: 'button', className: 'wua-link-btn', disabled: proxyBusy, onClick: onRotateSecret }, '轮换'),
											),
										)
										: react.createElement('span', { className: 'wua-list-meta' }, '已启用 · 密钥仅限本机查看或轮换')
								) : null,
							),
							react.createElement('div', { className: 'wua-list-row' },
								react.createElement('div', { className: 'wua-list-main' },
									react.createElement('div', { className: 'wua-list-text' },
										react.createElement('span', { className: 'wua-list-title' }, '强制 HTTPS 来源'),
										react.createElement('span', { className: 'wua-list-meta' }, 'X-Forwarded-Proto: https'),
									),
									react.createElement(Switch, { checked: requireHttps, disabled: !canEdit, onChange: setRequireHttps }),
								),
							),
							react.createElement('div', { className: 'wua-list-row' },
								react.createElement('div', { className: 'wua-list-main' },
									react.createElement('div', { className: 'wua-list-text' },
										react.createElement('span', { className: 'wua-list-title' }, 'DSH 重启后自动恢复'),
										react.createElement('span', { className: 'wua-list-sub' }, '默认关闭'),
									),
									react.createElement(Switch, { checked: autoStart, disabled: !canEdit, onChange: setAutoStart }),
								),
							),
						),
						proxyMsg ? react.createElement('p', { className: proxyMsg.kind === 'ok' ? 'wua-msg' : 'wua-err' }, proxyMsg.text) : null,
						isLocal ? react.createElement('div', { className: 'wua-actions' },
							react.createElement('button', {
								type: 'button',
								className: 'wua-btn',
								disabled: !canEdit,
								onClick: onSaveProxy,
							}, proxyRunning ? '保存并热更新' : '保存配置'),
							react.createElement('button', {
								type: 'button',
								className: 'wua-btn ghost',
								onClick: () => setShowSnippets((v) => !v),
							}, showSnippets ? '收起配置示例' : '反代配置示例'),
						) : null,
						(isLocal && showSnippets) ? react.createElement('div', { className: 'wua-code-card' },
							react.createElement('div', { className: 'wua-code-head' },
								react.createElement('div', { className: 'wua-code-tabs' },
									[['nginx', 'Nginx'], ['caddy', 'Caddy'], ['frp', 'FRP'], ['cloudflare', 'Cloudflare']].map(([k, label]) =>
										react.createElement('button', {
											key: k,
											type: 'button',
											className: snippetTab === k ? 'wua-code-tab active' : 'wua-code-tab',
											onClick: () => setSnippetTab(k),
										}, label),
									),
								),
								react.createElement('button', {
									type: 'button',
									className: 'wua-link-btn',
									onClick: () => copyText(snippetText).then((ok) => setProxyMsg({ kind: ok ? 'ok' : 'err', text: ok ? '已复制反代配置。' : '复制失败，请手动复制。' })),
								}, '复制'),
							),
							react.createElement('pre', { className: 'wua-pre' }, snippetText),
						) : null,
					);
				}

				// ---------------- 渲染：页签 3 安全记录 ----------------
				const EVENT_LABELS = {
					login_success: '登录成功',
					login_failure: '登录失败',
					login_rate_limited: '登录被限流',
					setup_success: '初始化成功',
					setup_failure: '初始化失败',
					configure_success: '修改凭据',
					configure_failure: '修改凭据失败',
					disable_success: '禁用认证',
					disable_failure: '禁用认证失败',
					logout: '退出登录',
					proxy_start: '开启反代端口',
					proxy_stop: '关闭反代端口',
					proxy_auto_stopped: '反代端口自动关闭',
					proxy_configure: '修改反代配置',
					proxy_secret_rotated: '轮换反代密钥',
					proxy_blocked: '反代网关拦截',
				};
				function fmtTime(ts) {
					if (!ts) return '?';
					const d = new Date(ts);
					if (Number.isNaN(d.getTime())) return String(ts).slice(5, 16).replace('T', ' ');
					const pad = (n) => String(n).padStart(2, '0');
					return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
				}

				function renderAuditTab() {
					return react.createElement('div', { className: 'wua-panel' },
						react.createElement('div', { className: 'wua-audit-head' },
							react.createElement('span', { className: 'wua-label' }, '最近安全审计记录（IP 经 HMAC 假名化）'),
							react.createElement('button', { type: 'button', className: 'wua-link-btn', onClick: refreshAudit }, '刷新'),
						),
						react.createElement('div', { className: 'wua-list-card' },
							audit === null
								? react.createElement('p', { className: 'wua-empty' }, '读取中…')
								: (audit.length === 0
									? react.createElement('p', { className: 'wua-empty' }, '暂无安全记录')
									: audit.map((entry, i) => react.createElement('div', { key: i, className: 'wua-audit-item' },
										react.createElement('div', { className: 'wua-audit-left' },
											react.createElement('div', { className: 'wua-audit-title' },
												react.createElement('span', null, EVENT_LABELS[entry.event] || entry.event),
												entry.username ? react.createElement('span', { className: 'wua-audit-user' }, entry.username) : null,
											),
											entry.detail ? react.createElement('span', { className: 'wua-audit-detail' }, entry.detail) : null,
										),
										react.createElement('div', { className: 'wua-audit-right' },
											react.createElement('span', { className: 'wua-audit-time' }, fmtTime(entry.ts)),
											entry.ip ? react.createElement('span', { className: 'wua-audit-ip' }, entry.ip) : null,
										),
									))),
						),
						react.createElement('p', { className: 'wua-footnote' },
							'完整审计日志可在插件目录运行 node index.js audit --limit 50 查看。'),
					);
				}

				return react.createElement('div', { className: 'wua-root' },
					react.createElement('div', { className: 'wua-seg', role: 'tablist' },
						react.createElement('button', {
							type: 'button',
							role: 'tab',
							'aria-selected': tab === 'auth',
							className: tab === 'auth' ? 'wua-seg-btn active' : 'wua-seg-btn',
							onClick: () => setTab('auth'),
						}, '账号密码'),
						react.createElement('button', {
							type: 'button',
							role: 'tab',
							'aria-selected': tab === 'proxy',
							className: tab === 'proxy' ? 'wua-seg-btn active' : 'wua-seg-btn',
							onClick: () => setTab('proxy'),
						}, '反代网关', proxyRunning ? react.createElement('span', { className: 'wua-seg-dot' }) : null),
						react.createElement('button', {
							type: 'button',
							role: 'tab',
							'aria-selected': tab === 'audit',
							className: tab === 'audit' ? 'wua-seg-btn active' : 'wua-seg-btn',
							onClick: () => setTab('audit'),
						}, '安全记录'),
					),
					tab === 'auth' ? renderAuthTab() : (tab === 'proxy' ? renderProxyTab() : renderAuditTab()),
				);
			}

			// ---------------- 注册 ----------------
			ctx.slots.inject('settings.section', () => ctx.slots.register({
				name: 'settings.section',
				id: 'webui-auth',
				order: 30,
				label: '身份认证',
			}, AuthSettings));
		}

		exports.apply = apply;
		exports.inject = inject;
		return module.exports;
	}
});
