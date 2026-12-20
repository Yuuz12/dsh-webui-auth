import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { mkdtempSync, rmSync, existsSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  PROXY_SECRET_HEADER,
  GATEWAY_HOP_HEADER,
  GATEWAY_PROTO_HEADER,
  GATEWAY_CLIENT_IP_HEADER,
  normalizeIp,
  isLoopbackIp,
  isPrivateIp,
  parseProxyIpRule,
  compileProxyIpRules,
  isAllowedPeerIp,
  parseAuthority,
  parseAllowedDomainEntry,
  extractClientIp,
  evaluateGatewayRequest,
  validateProxyConfig,
  resolveEffectiveBindHost,
  hasPublicProxyIp,
  generateProxySecret,
  ReverseProxyGateway,
} from '../lib/reverse-proxy.js'
import { apply, hashPassword } from '../index.js'

// ---------------- 1. IP / CIDR 规范化与匹配 ----------------

test('normalizeIp folds IPv4-mapped IPv6 and strips zone ids', () => {
  assert.equal(normalizeIp('192.168.1.2'), '192.168.1.2')
  assert.equal(normalizeIp('::ffff:192.168.1.2'), '192.168.1.2')
  assert.equal(normalizeIp('::ffff:c0a8:0102'), '192.168.1.2')
  assert.equal(normalizeIp('::1'), '::1')
  assert.equal(normalizeIp('[::1]'), '::1')
  assert.equal(normalizeIp('fe80::1%eth0'), 'fe80::1')
  assert.equal(normalizeIp('not-an-ip'), null)
  assert.equal(normalizeIp('010.0.0.1'), null)
})

test('parseProxyIpRule accepts valid IPs/CIDRs and rejects wildcards or overly broad prefixes', () => {
  assert.equal(parseProxyIpRule('192.168.1.2').ok, true)
  assert.equal(parseProxyIpRule('192.168.1.0/24').ok, true)
  assert.equal(parseProxyIpRule('100.64.0.0/10').ok, true)
  assert.equal(parseProxyIpRule('10.0.0.0/8').ok, true)
  assert.equal(parseProxyIpRule('fd00::/48').ok, true)
  assert.equal(parseProxyIpRule('2001:db8::/32').ok, true)

  // Fail-closed: reject unspecified and broad CIDRs
  assert.equal(parseProxyIpRule('0.0.0.0').ok, false)
  assert.equal(parseProxyIpRule('0.0.0.0/0').ok, false)
  assert.equal(parseProxyIpRule('10.0.0.0/7').ok, false)
  assert.equal(parseProxyIpRule('::').ok, false)
  assert.equal(parseProxyIpRule('::/0').ok, false)
  assert.equal(parseProxyIpRule('2001:db8::/16').ok, false)
  assert.equal(parseProxyIpRule('192.168.1.1/33').ok, false)
})

test('isAllowedPeerIp allows loopback + matched CIDRs and rejects others', () => {
  const rules = compileProxyIpRules(['192.168.10.2', '100.64.0.0/10', 'fd00:1234::/48'])
  assert.equal(isAllowedPeerIp('127.0.0.1', rules), true)
  assert.equal(isAllowedPeerIp('::ffff:127.0.0.1', rules), true)
  assert.equal(isAllowedPeerIp('::1', rules), true)
  assert.equal(isAllowedPeerIp('192.168.10.2', rules), true)
  assert.equal(isAllowedPeerIp('::ffff:192.168.10.2', rules), true)
  assert.equal(isAllowedPeerIp('100.88.1.5', rules), true)
  assert.equal(isAllowedPeerIp('fd00:1234::abcd', rules), true)

  assert.equal(isAllowedPeerIp('192.168.10.3', rules), false)
  assert.equal(isAllowedPeerIp('203.0.113.10', rules), false)
  assert.equal(isAllowedPeerIp('fd00:9999::1', rules), false)
  assert.equal(isLoopbackIp('127.0.0.1'), true)
  assert.equal(isPrivateIp('100.64.0.1'), true)
  assert.equal(isPrivateIp('203.0.113.10'), false)
})

// ---------------- 2. 域名 / Host / 配置校验 ----------------

test('parseAllowedDomainEntry normalizes exact hosts and rejects wildcards/paths', () => {
  const r1 = parseAllowedDomainEntry('https://DSH.Example.com/')
  assert.equal(r1.ok, true)
  assert.equal(r1.authority.host, 'dsh.example.com')

  const r2 = parseAllowedDomainEntry('dsh.example.com:8443')
  assert.equal(r2.ok, true)
  assert.equal(r2.authority.host, 'dsh.example.com:8443')

  assert.equal(parseAllowedDomainEntry('*.example.com').ok, false)
  assert.equal(parseAllowedDomainEntry('*').ok, false)
  assert.equal(parseAllowedDomainEntry('https://dsh.example.com/path').ok, false)
  assert.equal(parseAllowedDomainEntry('user@dsh.example.com').ok, false)
  assert.equal(parseAllowedDomainEntry('0.0.0.0').ok, false)
  assert.equal(parseAuthority('a.com, b.com'), null)
})

test('validateProxyConfig enforces safe bindHost, port conflict, and auto bind selection', () => {
  // No remote IP + explicit 0.0.0.0 must be rejected
  const badBind = validateProxyConfig({
    port: 3081,
    bindHost: '0.0.0.0',
    allowedDomains: ['dsh.example.com'],
    allowedProxyIps: [],
  }, null, 3080)
  assert.equal(badBind.ok, false)
  assert.equal(badBind.error, 'remote-ip-required')

  // Port conflict with DSH upstream port
  const badPort = validateProxyConfig({
    port: 3080,
    allowedDomains: ['dsh.example.com'],
  }, null, 3080)
  assert.equal(badPort.ok, false)
  assert.equal(badPort.error, 'port-conflict')

  // Local proxy only -> auto binds 127.0.0.1
  const localCfg = validateProxyConfig({
    port: 3081,
    bindHost: 'auto',
    allowedDomains: ['dsh.example.com'],
    allowedProxyIps: [],
  }, null, 3080)
  assert.equal(localCfg.ok, true)
  assert.equal(resolveEffectiveBindHost(localCfg.config).host, '127.0.0.1')
  assert.equal(hasPublicProxyIp(localCfg.config), false)

  // Remote IPv4 proxy -> auto binds 0.0.0.0
  const remoteV4 = validateProxyConfig({
    port: 3081,
    bindHost: 'auto',
    allowedDomains: ['dsh.example.com'],
    allowedProxyIps: ['192.168.1.2'],
  }, null, 3080)
  assert.equal(remoteV4.ok, true)
  assert.equal(resolveEffectiveBindHost(remoteV4.config).host, '0.0.0.0')

  // Remote IPv6 proxy -> auto binds :: dual-stack
  const remoteV6 = validateProxyConfig({
    port: 3081,
    bindHost: 'auto',
    allowedDomains: ['dsh.example.com'],
    allowedProxyIps: ['fd00::2'],
  }, null, 3080)
  assert.equal(remoteV6.ok, true)
  assert.equal(resolveEffectiveBindHost(remoteV6.config).host, '::')
  assert.equal(resolveEffectiveBindHost(remoteV6.config).ipv6Only, false)

  // Public proxy IP warning detection
  const pubCfg = validateProxyConfig({
    port: 3081,
    allowedDomains: ['dsh.example.com'],
    allowedProxyIps: ['203.0.113.50'],
  }, null, 3080)
  assert.equal(pubCfg.ok, true)
  assert.equal(hasPublicProxyIp(pubCfg.config), true)
})

// ---------------- 3. 请求安全评估（反绕过 / 反 CSRF / 反 IP 伪造） ----------------

test('evaluateGatewayRequest enforces zero-trust IP, secret, HTTPS, Host, Origin, and Sec-Fetch-Site', () => {
  const secret = generateProxySecret()
  const policy = {
    compiledDomains: [parseAuthority('dsh.example.com'), parseAuthority('dsh.example.com:8443')],
    compiledProxyRules: compileProxyIpRules(['192.168.1.2']),
    requireSecret: true,
    secret,
    requireHttps: true,
  }

  // Valid HTTPS proxied POST from allowed proxy IP
  const ok = evaluateGatewayRequest({
    method: 'POST',
    url: '/api/chat',
    socket: { remoteAddress: '::ffff:192.168.1.2' },
    headers: {
      host: 'dsh.example.com',
      origin: 'https://dsh.example.com',
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '9.9.9.9, 203.0.113.77',
      'sec-fetch-site': 'same-origin',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(ok.ok, true)
  assert.equal(ok.clientIp, '203.0.113.77') // rightmost untrusted IP, immune to left-side XFF spoof
  assert.equal(ok.externalProto, 'https')

  // Spoofed peer IP denied even with XFF=127.0.0.1
  const badPeer = evaluateGatewayRequest({
    method: 'GET',
    url: '/',
    socket: { remoteAddress: '192.168.1.99' },
    headers: {
      host: 'dsh.example.com',
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '127.0.0.1',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(badPeer.ok, false)
  assert.equal(badPeer.reason, 'peer_ip_denied')

  // Wrong or missing secret denied
  const badSecret = evaluateGatewayRequest({
    method: 'GET',
    url: '/',
    socket: { remoteAddress: '127.0.0.1' },
    headers: { host: 'dsh.example.com', 'x-forwarded-proto': 'https', [PROXY_SECRET_HEADER]: 'wrong' },
  }, policy)
  assert.equal(badSecret.ok, false)
  assert.equal(badSecret.reason, 'proxy_secret_invalid')

  // Forged X-Forwarded-Host: localhost CANNOT bypass requireHttps when Host is external
  const xfhDowngrade = evaluateGatewayRequest({
    method: 'GET',
    url: '/',
    socket: { remoteAddress: '127.0.0.1' },
    headers: {
      host: 'dsh.example.com',
      'x-forwarded-host': 'localhost',
      'x-forwarded-proto': 'http',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(xfhDowngrade.ok, false)
  assert.equal(xfhDowngrade.reason, 'https_required')

  // Non-loopback peer cannot claim Host: localhost
  const remoteLocalhost = evaluateGatewayRequest({
    method: 'GET',
    url: '/',
    socket: { remoteAddress: '192.168.1.2' },
    headers: {
      host: 'localhost:3081',
      'x-forwarded-proto': 'https',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(remoteLocalhost.ok, false)
  assert.equal(remoteLocalhost.reason, 'host_not_allowed')

  // Wrong port on allowed domain denied
  const wrongPort = evaluateGatewayRequest({
    method: 'GET',
    url: '/',
    socket: { remoteAddress: '127.0.0.1' },
    headers: { host: 'dsh.example.com:9999', 'x-forwarded-proto': 'https', [PROXY_SECRET_HEADER]: secret },
  }, policy)
  assert.equal(wrongPort.ok, false)
  assert.equal(wrongPort.reason, 'host_not_allowed')

  // Origin mismatch on POST denied (CSRF defense)
  const csrf = evaluateGatewayRequest({
    method: 'POST',
    url: '/api/run',
    socket: { remoteAddress: '127.0.0.1' },
    headers: {
      host: 'dsh.example.com',
      origin: 'https://evil.com',
      'x-forwarded-proto': 'https',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(csrf.ok, false)
  assert.equal(csrf.reason, 'origin_mismatch')

  // WebSocket upgrade without Origin denied (CSWSH defense)
  const wsNoOrigin = evaluateGatewayRequest({
    method: 'GET',
    url: '/ws',
    socket: { remoteAddress: '127.0.0.1' },
    headers: {
      host: 'dsh.example.com',
      'x-forwarded-proto': 'https',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy, { isUpgrade: true })
  assert.equal(wsNoOrigin.ok, false)
  assert.equal(wsNoOrigin.reason, 'ws_origin_missing')

  // Cross-site API request denied via Sec-Fetch-Site
  const crossSiteApi = evaluateGatewayRequest({
    method: 'GET',
    url: '/api/sessions',
    socket: { remoteAddress: '127.0.0.1' },
    headers: {
      host: 'dsh.example.com',
      'x-forwarded-proto': 'https',
      'sec-fetch-site': 'cross-site',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(crossSiteApi.ok, false)
  assert.equal(crossSiteApi.reason, 'cross_site_denied')

  // Top-level GET HTML navigation from external link allowed
  const topNav = evaluateGatewayRequest({
    method: 'GET',
    url: '/',
    socket: { remoteAddress: '127.0.0.1' },
    headers: {
      host: 'dsh.example.com',
      'x-forwarded-proto': 'https',
      'sec-fetch-site': 'cross-site',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-dest': 'document',
      [PROXY_SECRET_HEADER]: secret,
    },
  }, policy)
  assert.equal(topNav.ok, true)
})

test('extractClientIp skips trusted proxy hops from right to left', () => {
  const rules = compileProxyIpRules(['192.168.1.2', '10.0.0.5'])
  assert.equal(
    extractClientIp({ 'x-forwarded-for': '1.1.1.1, 198.51.100.8, 10.0.0.5' }, '192.168.1.2', rules),
    '198.51.100.8',
  )
  assert.equal(
    extractClientIp({ 'x-real-ip': '198.51.100.9' }, '192.168.1.2', rules),
    '198.51.100.9',
  )
})

// ---------------- 4. 实时 HTTP + WebSocket + 急停端到端测试 ----------------

test('ReverseProxyGateway proxies HTTP & WebSocket, rewrites headers/cookies, blocks attacks, and kills sockets on stop', async () => {
  const secret = generateProxySecret()
  let lastSeenUpstreamHeaders = null

  // Mock DSH loopback upstream server
  const upstream = createHttpServer((req, res) => {
    lastSeenUpstreamHeaders = { ...req.headers }
    if (req.url === '/redirect') {
      const addr = upstream.address()
      res.writeHead(302, { location: `http://127.0.0.1:${addr.port}/after-login?ok=1` })
      res.end()
      return
    }
    res.writeHead(200, {
      'content-type': 'application/json',
      'set-cookie': ['dsh_wua_session=abc; HttpOnly; SameSite=Lax; Path=/'],
    })
    res.end(JSON.stringify({ ok: true, host: req.headers.host, origin: req.headers.origin }))
  })
  upstream.on('upgrade', (req, socket) => {
    lastSeenUpstreamHeaders = { ...req.headers }
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + '\r\n',
    )
    socket.on('data', (chunk) => socket.write(chunk))
    socket.on('end', () => socket.destroy())
    socket.on('error', () => socket.destroy())
  })

  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve))
  const upstreamPort = upstream.address().port

  const blockedReasons = []
  const gw = new ReverseProxyGateway({
    onBlocked: (reason) => blockedReasons.push(reason),
  })

  try {
    const st = await gw.start({
      v: 1,
      port: 0,
      bindHost: '127.0.0.1',
      allowedDomains: ['dsh.example.com'],
      allowedProxyIps: [],
      requireSecret: true,
      secret,
      requireHttps: true,
      autoStart: false,
      desiredRunning: true,
    }, { protocol: 'http:', host: '127.0.0.1', port: upstreamPort })

    assert.equal(st.running, true)
    assert.ok(st.listenPort > 0)

    const sendReq = (path, headers) => new Promise((resolve, reject) => {
      const req = httpRequest({
        host: '127.0.0.1',
        port: st.listenPort,
        method: 'GET',
        path,
        headers,
      }, (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }))
      })
      req.on('error', reject)
      req.end()
    })

    // 1) Valid proxied HTTPS request
    const r1 = await sendReq('/ping', {
      host: 'dsh.example.com',
      origin: 'https://dsh.example.com',
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '8.8.8.8, 203.0.113.42',
      'cf-connecting-ip': '1.2.3.4',
      [PROXY_SECRET_HEADER]: secret,
    })
    assert.equal(r1.status, 200)
    assert.equal(lastSeenUpstreamHeaders.host, `127.0.0.1:${upstreamPort}`)
    assert.equal(lastSeenUpstreamHeaders.origin, `http://127.0.0.1:${upstreamPort}`)
    assert.equal(lastSeenUpstreamHeaders[PROXY_SECRET_HEADER], undefined)
    assert.equal(lastSeenUpstreamHeaders['cf-connecting-ip'], undefined)
    assert.equal(lastSeenUpstreamHeaders[GATEWAY_HOP_HEADER], gw.hopSecret)
    assert.equal(lastSeenUpstreamHeaders[GATEWAY_PROTO_HEADER], 'https')
    assert.equal(lastSeenUpstreamHeaders[GATEWAY_CLIENT_IP_HEADER], '203.0.113.42')
    assert.equal(lastSeenUpstreamHeaders['x-forwarded-for'], '203.0.113.42')
    assert.ok(Array.isArray(r1.headers['set-cookie']) && r1.headers['set-cookie'][0].includes('; Secure'))

    // 2) Upstream loopback absolute Location rewritten to relative path
    const rRedir = await sendReq('/redirect', {
      host: 'dsh.example.com',
      'x-forwarded-proto': 'https',
      [PROXY_SECRET_HEADER]: secret,
    })
    assert.equal(rRedir.status, 302)
    assert.equal(rRedir.headers.location, '/after-login?ok=1')

    // 3) Blocked without secret
    const rBad = await sendReq('/ping', {
      host: 'dsh.example.com',
      'x-forwarded-proto': 'https',
    })
    assert.equal(rBad.status, 403)
    assert.ok(blockedReasons.includes('proxy_secret_invalid'))

    // 4) Live WebSocket upgrade + instant disconnect on stop()
    const wsSocket = await new Promise((resolve, reject) => {
      const req = httpRequest({
        host: '127.0.0.1',
        port: st.listenPort,
        method: 'GET',
        path: '/ws',
        headers: {
          host: 'dsh.example.com',
          origin: 'https://dsh.example.com',
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
          'sec-websocket-version': '13',
          'x-forwarded-proto': 'https',
          [PROXY_SECRET_HEADER]: secret,
        },
      })
      req.on('upgrade', (_res, sock) => resolve(sock))
      req.on('response', (res) => reject(new Error(`unexpected HTTP ${res.statusCode}`)))
      req.on('error', reject)
      req.end()
    })

    const echoed = await new Promise((resolve, reject) => {
      wsSocket.once('data', (d) => resolve(d.toString('utf8')))
      wsSocket.once('error', reject)
      wsSocket.write('hello-dsh-ws')
    })
    assert.equal(echoed, 'hello-dsh-ws')
    assert.equal(gw.getStatus().activeWebSockets, 1)

    wsSocket.resume()
    const closedPromise = new Promise((resolve) => wsSocket.once('close', () => resolve(true)))
    await gw.stop()
    assert.equal(await closedPromise, true)
    assert.equal(gw.running, false)
  } finally {
    await gw.stop()
    await new Promise((resolve) => {
      upstream.close(() => resolve())
      if (typeof upstream.closeAllConnections === 'function') upstream.closeAllConnections()
    })
  }
})

// ---------------- 5. 插件级权限边界与密码认证联动测试 ----------------

test('plugin proxy endpoints enforce auth-required, local-only start/config/rotate, remote kill-switch, and auto-stop on disable', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wua-proxy-'))
  const proxyCfgFile = join(dir, 'reverse-proxy.json')
  let credsJson = null
  const upstream = createHttpServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok-upstream')
  })
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve))
  const upstreamPort = upstream.address().port

  const routes = new Map()
  const disposers = []
  const authService = { register: () => async () => {} }
  const connection = {
    createPeer: () => ({ id: 'p1', signal: new AbortController().signal, async dispose() {} }),
    admit: () => ({ rejection: 401 }),
    authentication: authService,
  }
  const webServer = {
    protocol: 'http:',
    host: '127.0.0.1',
    port: upstreamPort,
    register(r) {
      routes.set(r.path, r)
      return () => {}
    },
  }
  const fsSvc = {
    resolve: async (p) => p,
    readText: async () => {
      if (credsJson === null) throw new Error('ENOENT')
      return credsJson
    },
    writeText: async (_t, text) => { credsJson = text },
  }
  const services = new Map([
    ['webServer', webServer],
    ['connection', connection],
    ['connection.authentication', authService],
    ['fs', fsSvc],
  ])
  const ctx = {
    webServer,
    fs: fsSvc,
    logger: { info() {}, warn() {}, error() {} },
    get: (k) => services.get(k),
    on() {},
    effect(fn) {
      const d = fn()
      if (typeof d === 'function') disposers.push(d)
    },
    inject(deps, cb) {
      if (deps.every((k) => services.has(k))) {
        const sub = Object.create(ctx)
        for (const k of deps) sub[k] = services.get(k)
        cb(sub)
      }
    },
  }

  function invokeRoute(path, { method = 'GET', body = null, remoteAddress = '127.0.0.1', headers = {} } = {}) {
    const route = routes.get(path)
    assert.ok(route, `missing route ${path}`)
    return new Promise((resolve, reject) => {
      const dataHandlers = []
      const endHandlers = []
      const req = {
        method,
        url: path,
        headers: { host: `127.0.0.1:${upstreamPort}`, ...headers },
        socket: { remoteAddress, localAddress: '127.0.0.1', localPort: upstreamPort },
        on(ev, fn) {
          if (ev === 'data') dataHandlers.push(fn)
          if (ev === 'end') endHandlers.push(fn)
        },
      }
      const res = {
        status: null,
        headers: {},
        body: '',
        setHeader(k, v) { this.headers[k.toLowerCase()] = v },
        writeHead(status, h) {
          this.status = status
          Object.assign(this.headers, h || {})
        },
        end(chunk) {
          if (chunk) this.body += String(chunk)
          resolve({ status: this.status, headers: this.headers, json: this.body ? JSON.parse(this.body) : null })
        },
      }
      Promise.resolve(route.handler(req, res)).catch(reject)
      queueMicrotask(() => {
        if (body !== null) {
          const buf = Buffer.from(JSON.stringify(body), 'utf8')
          for (const fn of dataHandlers) fn(buf)
        }
        for (const fn of endHandlers) fn()
      })
    })
  }

  await apply(ctx, {
    proxyConfigPath: proxyCfgFile,
    auditFilePath: join(dir, 'audit.jsonl'),
    sessionsFilePath: join(dir, 'sessions.jsonl'),
  })
  try {
    // 1) Cannot start proxy before password auth is enabled
    const startBeforeAuth = await invokeRoute('/dsh-webui-auth/proxy/start', {
      method: 'POST',
      body: { port: 0, allowedDomains: ['dsh.example.com'] },
    })
    assert.equal(startBeforeAuth.json.ok, false)
    assert.equal(startBeforeAuth.json.error, 'auth-required')

    // 2) Enable password auth via /configure
    const password = 'Str0ng!Password'
    const cfgAuth = await invokeRoute('/dsh-webui-auth/configure', {
      method: 'POST',
      body: { username: 'admin', password, ttl: 12 },
    })
    assert.equal(cfgAuth.json.ok, true)

    // 3) Non-loopback request rejected on /proxy/configure, /proxy/start, /proxy/rotate-secret
    const remoteStatus = await invokeRoute('/dsh-webui-auth/proxy/status', { remoteAddress: '192.168.1.20' })
    assert.equal(remoteStatus.json.isLocalRequest, false)
    assert.equal(remoteStatus.json.config.secret, null)
    assert.deepEqual(remoteStatus.json.localInterfaces, [])

    const remoteCfg = await invokeRoute('/dsh-webui-auth/proxy/configure', {
      method: 'POST',
      remoteAddress: '192.168.1.20',
      body: { allowedDomains: ['evil.com'] },
    })
    assert.equal(remoteCfg.status, 403)
    assert.equal(remoteCfg.json.error, 'local-only')

    const remoteStart = await invokeRoute('/dsh-webui-auth/proxy/start', {
      method: 'POST',
      remoteAddress: '192.168.1.20',
      body: { allowedDomains: ['dsh.example.com'] },
    })
    assert.equal(remoteStart.status, 403)
    assert.equal(remoteStart.json.error, 'local-only')

    const remoteRotate = await invokeRoute('/dsh-webui-auth/proxy/rotate-secret', {
      method: 'POST',
      remoteAddress: '192.168.1.20',
      body: {},
    })
    assert.equal(remoteRotate.status, 403)
    assert.equal(remoteRotate.json.error, 'local-only')

    // 4) Local user sees secret & can one-click start on an unused port
    const localStatus = await invokeRoute('/dsh-webui-auth/proxy/status')
    assert.equal(localStatus.json.isLocalRequest, true)
    assert.ok(typeof localStatus.json.config.secret === 'string' && localStatus.json.config.secret.length === 64)

    // Pick a free high port
    const probe = createHttpServer()
    await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve))
    const freePort = probe.address().port
    await new Promise((resolve) => probe.close(resolve))

    const started = await invokeRoute('/dsh-webui-auth/proxy/start', {
      method: 'POST',
      body: { port: freePort, bindHost: 'auto', allowedDomains: ['dsh.example.com'], allowedProxyIps: [] },
    })
    assert.equal(started.json.ok, true)
    assert.equal(started.json.status.running, true)
    assert.equal(started.json.status.listenHost, '127.0.0.1')
    assert.equal(started.json.status.listenPort, freePort)
    assert.equal(existsSync(proxyCfgFile), true)
    const persisted = JSON.parse(readFileSync(proxyCfgFile, 'utf8'))
    assert.equal(persisted.desiredRunning, true)
    assert.equal(persisted.autoStart, false)

    // 5) Remote session CAN trigger emergency kill-switch (/proxy/stop)
    const remoteStop = await invokeRoute('/dsh-webui-auth/proxy/stop', {
      method: 'POST',
      remoteAddress: '192.168.1.20',
      body: {},
    })
    assert.equal(remoteStop.status, 200)
    assert.equal(remoteStop.json.ok, true)
    assert.equal(remoteStop.json.status.running, false)

    // 6) Restart gateway, then disable password auth -> gateway must auto-stop!
    const startedAgain = await invokeRoute('/dsh-webui-auth/proxy/start', {
      method: 'POST',
      body: { port: freePort, allowedDomains: ['dsh.example.com'] },
    })
    assert.equal(startedAgain.json.status.running, true)

    // Sanity check hashPassword import wasn't unused; disable auth with real password
    assert.ok(typeof hashPassword === 'function')
    const disabled = await invokeRoute('/dsh-webui-auth/disable', {
      method: 'POST',
      body: { current: password },
    })
    assert.equal(disabled.json.ok, true)
    assert.equal(disabled.json.proxyStopped, true)

    const afterDisable = await invokeRoute('/dsh-webui-auth/proxy/status')
    assert.equal(afterDisable.json.status.running, false)
  } finally {
    for (const d of disposers) await d()
    if (typeof upstream.closeAllConnections === 'function') upstream.closeAllConnections()
    await new Promise((resolve) => upstream.close(resolve))
    rmSync(dir, { recursive: true, force: true })
  }
})

// ---------------- 6. 真实端到端：请求经网关进入插件端点（验证 hop 令牌隔离与远端急停） ----------------

test('real HTTP round-trip through live gateway into plugin routes enforces hop-token local isolation, Secure cookies, and remote kill-switch', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wua-e2e-'))
  const proxyCfgFile = join(dir, 'reverse-proxy.json')
  let credsJson = null
  const routes = new Map()
  const disposers = []

  const dshServer = createHttpServer((req, res) => {
    const pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname
    const route = routes.get(pathname)
    if (!route) {
      res.writeHead(404)
      res.end('not found')
      return
    }
    Promise.resolve(route.handler(req, res)).catch((err) => {
      if (!res.headersSent) res.writeHead(500)
      res.end(String(err))
    })
  })
  await new Promise((resolve) => dshServer.listen(0, '127.0.0.1', resolve))
  const dshPort = dshServer.address().port

  const authService = { register: () => async () => {} }
  const connection = {
    createPeer: () => ({ id: 'p-e2e', signal: new AbortController().signal, async dispose() {} }),
    admit: () => ({ rejection: 401 }),
    authentication: authService,
  }
  const webServer = {
    protocol: 'http:',
    host: '127.0.0.1',
    port: dshPort,
    register(r) {
      routes.set(r.path, r)
      return () => routes.delete(r.path)
    },
  }
  const fsSvc = {
    resolve: async (p) => p,
    readText: async () => {
      if (credsJson === null) throw new Error('ENOENT')
      return credsJson
    },
    writeText: async (_t, text) => { credsJson = text },
  }
  const services = new Map([
    ['webServer', webServer],
    ['connection', connection],
    ['connection.authentication', authService],
    ['fs', fsSvc],
  ])
  const ctx = {
    webServer,
    fs: fsSvc,
    logger: { info() {}, warn() {}, error() {} },
    get: (k) => services.get(k),
    on() {},
    effect(fn) {
      const d = fn()
      if (typeof d === 'function') disposers.push(d)
    },
    inject(deps, cb) {
      if (deps.every((k) => services.has(k))) {
        const sub = Object.create(ctx)
        for (const k of deps) sub[k] = services.get(k)
        cb(sub)
      }
    },
  }

  function rawReq(port, method, path, { headers = {}, body = null } = {}) {
    return new Promise((resolve, reject) => {
      const payload = body !== null ? JSON.stringify(body) : null
      const reqHeaders = { ...headers }
      if (payload !== null) {
        reqHeaders['content-type'] = 'application/json'
        reqHeaders['content-length'] = String(Buffer.byteLength(payload))
      }
      const req = httpRequest({
        host: '127.0.0.1',
        port,
        method,
        path,
        headers: reqHeaders,
        agent: false,
      }, (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try { json = JSON.parse(text) } catch (e) { /* plain text */ }
          resolve({ status: res.statusCode, headers: res.headers, text, json })
        })
      })
      req.on('error', reject)
      if (payload !== null) req.write(payload)
      req.end()
    })
  }

  await apply(ctx, {
    proxyConfigPath: proxyCfgFile,
    auditFilePath: join(dir, 'audit.jsonl'),
    sessionsFilePath: join(dir, 'sessions.jsonl'),
  })
  try {
    const password = 'Str0ng!Password'
    // 1) Local setup password auth
    const cfgAuth = await rawReq(dshPort, 'POST', '/dsh-webui-auth/configure', {
      body: { username: 'admin', password, ttl: 12 },
    })
    assert.equal(cfgAuth.status, 200)
    assert.equal(cfgAuth.json.ok, true)

    // 2) Pick free port and one-click start gateway from localhost
    const probe = createHttpServer()
    await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve))
    const gwPort = probe.address().port
    await new Promise((resolve) => probe.close(resolve))

    const startRes = await rawReq(dshPort, 'POST', '/dsh-webui-auth/proxy/start', {
      body: { port: gwPort, bindHost: 'auto', allowedDomains: ['dsh.example.com'], allowedProxyIps: [] },
    })
    assert.equal(startRes.status, 200)
    assert.equal(startRes.json.ok, true)
    const secret = startRes.json.config.secret
    assert.ok(secret && secret.length === 64)

    const proxyHeaders = {
      host: 'dsh.example.com',
      origin: 'https://dsh.example.com',
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '203.0.113.55',
      'sec-fetch-site': 'same-origin',
      [PROXY_SECRET_HEADER]: secret,
    }

    // 3) Login via gateway over HTTPS -> Set-Cookie MUST contain ; Secure
    const loginRes = await rawReq(gwPort, 'POST', '/dsh-webui-auth/login', {
      headers: proxyHeaders,
      body: { username: 'admin', password },
    })
    assert.equal(loginRes.status, 200)
    assert.equal(loginRes.json.ok, true)
    const cookies = loginRes.headers['set-cookie'] || []
    assert.ok(cookies.some((c) => c.includes('dsh_wua_session=') && /;\s*Secure\b/i.test(c)))

    // 4) Status via gateway -> MUST detect viaGateway=true, isLocalRequest=false, hide secret & NICs!
    const gwStatus = await rawReq(gwPort, 'GET', '/dsh-webui-auth/proxy/status', { headers: proxyHeaders })
    assert.equal(gwStatus.status, 200)
    assert.equal(gwStatus.json.viaGateway, true)
    assert.equal(gwStatus.json.isLocalRequest, false)
    assert.equal(gwStatus.json.config.secret, null)
    assert.deepEqual(gwStatus.json.localInterfaces, [])

    // 5) Configure & Rotate via gateway -> MUST be rejected 403 local-only!
    const gwCfg = await rawReq(gwPort, 'POST', '/dsh-webui-auth/proxy/configure', {
      headers: proxyHeaders,
      body: { allowedDomains: ['evil.example.com'] },
    })
    assert.equal(gwCfg.status, 403)
    assert.equal(gwCfg.json.error, 'local-only')

    const gwRot = await rawReq(gwPort, 'POST', '/dsh-webui-auth/proxy/rotate-secret', {
      headers: proxyHeaders,
      body: {},
    })
    assert.equal(gwRot.status, 403)
    assert.equal(gwRot.json.error, 'local-only')

    // 6) Emergency kill-switch via gateway -> succeeds AND shuts down gateway cleanly!
    const gwStop = await rawReq(gwPort, 'POST', '/dsh-webui-auth/proxy/stop', {
      headers: proxyHeaders,
      body: {},
    })
    assert.equal(gwStop.status, 200)
    assert.equal(gwStop.json.ok, true)
    assert.equal(gwStop.json.disconnected, true)

    // Wait briefly for post-response teardown, then verify local status shows running=false
    await new Promise((r) => setTimeout(r, 220))
    const localAfter = await rawReq(dshPort, 'GET', '/dsh-webui-auth/proxy/status')
    assert.equal(localAfter.json.status.running, false)
  } finally {
    for (const d of disposers) await d()
    await new Promise((resolve) => {
      dshServer.close(() => resolve())
      if (typeof dshServer.closeAllConnections === 'function') dshServer.closeAllConnections()
    })
    rmSync(dir, { recursive: true, force: true })
  }
})
