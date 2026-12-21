import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  apply,
  coreAuthCookieName,
  clearCoreAuthCookieIfPresent,
  clearAllCoreAuthCookies,
  REAUTH_COOKIE_NAME,
  BOUND_COOKIE_NAME,
  COOKIE_NAME,
} from '../index.js'

function makeFakeContext({ withAuth = true } = {}) {
  const routes = []
  const providers = []
  const listeners = new Map()
  const logs = { info: [], warn: [], error: [] }
  const disposers = []

  const webServer = {
    protocol: 'http:',
    register(route) {
      routes.push(route)
      return () => {}
    },
  }
  const authService = {
    register(provider) {
      providers.push(provider)
      return async () => {}
    },
  }
  const connection = {
    createPeer(opts) {
      const ac = new AbortController()
      return { id: 'fake-peer', principal: opts.principal, interactions: opts.interactions, signal: ac.signal, async dispose() { ac.abort() } }
    },
    admit() { return { rejection: 401 } },
    authentication: withAuth ? authService : undefined,
  }

  const services = new Map([
    ['webServer', webServer],
    ['connection', connection],
    ['fs', { resolve: async (p) => p, readText: async () => { throw new Error('ENOENT') }, writeText: async () => {} }],
  ])
  if (withAuth) services.set('connection.authentication', authService)

  const rawCtx = {
    webServer,
    fs: services.get('fs'),
    logger: {
      info: (m) => logs.info.push(String(m)),
      warn: (m) => logs.warn.push(String(m)),
      error: (m) => logs.error.push(String(m)),
    },
    get(key) { return services.get(key) },
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, [])
      listeners.get(event).push(fn)
    },
    effect(fn) {
      const d = fn()
      if (typeof d === 'function') disposers.push(d)
    },
    inject(deps, cb) {
      if (deps.every((k) => services.has(k))) {
        const sub = Object.create(rawCtx)
        for (const k of deps) sub[k] = services.get(k)
        cb(sub)
      }
    },
  }
  // 模拟真实 Cordis 严格 Proxy：访问未在 inject 中声明的属性必须直接抛错
  const allowedKeys = new Set(Object.keys(rawCtx))
  const ctx = new Proxy(rawCtx, {
    get(target, prop, receiver) {
      if (typeof prop === 'string' && !allowedKeys.has(prop)) {
        throw new Error(`cannot get property "${prop}" without inject`)
      }
      return Reflect.get(target, prop, receiver)
    },
  })
  return { ctx, routes, providers, listeners, logs, disposers }
}

test('source code uses only public extension points (no private webServer access or desktop hacks)', () => {
  const src = readFileSync(new URL('../index.js', import.meta.url), 'utf8')
  const clientSrc = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')

  // Must not touch private webServer internals or claim prefix ''
  assert.doesNotMatch(src, /webServer\.(exact|prefixes|upgrades|fallback|serveResource)\b/)
  assert.doesNotMatch(src, /path:\s*['"]['"]/)
  assert.doesNotMatch(src, /desktop-adapter|desktop-session|desktopToken/)
  assert.doesNotMatch(clientSrc, /desktop-session|desktopLock|__desktopLockInternals/)

  // Every webServer.register(...) call must declare explicit auth policy
  const regMatches = [...src.matchAll(/webServer\.register\(\{([\s\S]*?)\}\)/g)]
  assert.ok(regMatches.length >= 7, 'expected at least 7 route registrations')
  for (const m of regMatches) {
    assert.match(m[1], /auth:\s*'(anonymous|required)'/, `missing explicit auth policy in route: ${m[1].slice(0, 80)}`)
  }
})

test('0.3.0+ context registers provider, explicit route auth policies, and entry-url', async () => {
  const { ctx, routes, providers, listeners, disposers } = makeFakeContext({ withAuth: true })
  await apply(ctx)
  try {
    assert.equal(providers.length, 1)

    const byPath = new Map(routes.map((r) => [r.path, r]))
    assert.equal(byPath.get('/dsh-webui-auth/login')?.auth, 'anonymous')
    assert.equal(byPath.get('/dsh-webui-auth/setup')?.auth, 'anonymous')
    assert.equal(byPath.get('/dsh-webui-auth/logout')?.auth, 'anonymous')
    assert.equal(byPath.get('/dsh-webui-auth/status')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/session-verify')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/audit')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/configure')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/disable')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/proxy/status')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/proxy/configure')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/proxy/start')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/proxy/stop')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/proxy/rotate-secret')?.auth, 'required')
    assert.equal(byPath.has(''), false)
    assert.equal(byPath.has('/dsh-webui-auth/desktop-session'), false)

    const entries = []
    for (const fn of listeners.get('webserver/entry-url') || []) fn('http://127.0.0.1:3080', entries)
    assert.deepEqual(entries, [{
      label: 'dsh-webui-auth',
      url: 'http://127.0.0.1:3080/dsh-webui-auth/login',
      open: false,
    }])
  } finally {
    for (const d of disposers) await d()
  }
})

test('0.2.x context without connection.authentication logs unsupported core and stays inactive', async () => {
  const { ctx, providers, logs, listeners, disposers } = makeFakeContext({ withAuth: false })
  await apply(ctx)
  try {
    assert.equal(providers.length, 0)
    assert.ok(logs.error.some((m) => m.includes('unsupported core')), 'expected unsupported core error log')

    // Navigation middleware must pass through when inactive
    const gate = (listeners.get('webserver/request') || [])[0]
    assert.ok(gate)
    let passed = false
    await gate({ method: 'GET', url: '/', headers: { accept: 'text/html' } }, {}, async () => { passed = true })
    assert.equal(passed, true)
  } finally {
    for (const d of disposers) await d()
  }
})

test('clearCoreAuthCookieIfPresent only expires current authority dsh-auth-* cookie', () => {
  const name3080 = coreAuthCookieName({ headers: { host: '127.0.0.1:3080' } }, false)
  const name3081 = coreAuthCookieName({ headers: { host: '127.0.0.1:3081' } }, false)
  assert.match(name3080, /^dsh-auth-[A-Za-z0-9_-]{43}$/)
  assert.notEqual(name3080, name3081)

  // Present for current host -> returns clearing Set-Cookie header
  const cleared = clearCoreAuthCookieIfPresent({
    headers: { host: '127.0.0.1:3080', cookie: `${name3080}=v1.abc; ${name3081}=v1.def` },
  }, false)
  assert.ok(cleared && cleared.startsWith(`${name3080}=; Max-Age=0; Path=/;`))
  assert.ok(cleared.includes('SameSite=Strict'))

  // Only another port's cookie present -> returns null (does not touch other ports)
  const untouched = clearCoreAuthCookieIfPresent({
    headers: { host: '127.0.0.1:3080', cookie: `${name3081}=v1.def` },
  }, false)
  assert.equal(untouched, null)
})

test('sessionCookie omits Max-Age for browser session (ttl=0) and includes it for fixed TTL', async () => {
  const { sessionCookie } = await import('../index.js')
  const browserC = sessionCookie('abc', undefined, false)
  assert.doesNotMatch(browserC, /Max-Age=/i)
  assert.doesNotMatch(browserC, /Expires=/i)

  const fixedC = sessionCookie('abc', 3600, true)
  assert.match(fixedC, /Max-Age=3600/)
  assert.match(fixedC, /;\s*Secure\b/)
})

test('Desktop session-verify, logout reauth cookie, and allowNativeToken toggle work end-to-end', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wua-reauth-'))
  let credsJson = null
  const routes = new Map()
  const listeners = new Map()
  const disposers = []
  const authService = { register: () => async () => {} }
  const nativePeer = { id: 'core-native-peer', signal: new AbortController().signal, async dispose() {} }
  const connection = {
    createPeer: () => ({ id: 'plugin-peer', signal: new AbortController().signal, async dispose() {} }),
    admit: () => ({ peer: nativePeer }),
    authentication: authService,
  }
  const webServer = {
    protocol: 'http:',
    host: '127.0.0.1',
    port: 3080,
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
    on(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, [])
      listeners.get(ev).push(fn)
    },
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

  function invoke(path, { method = 'GET', body = null, headers = {}, remoteAddress = '127.0.0.1' } = {}) {
    const route = routes.get(path)
    assert.ok(route, `missing route ${path}`)
    return new Promise((resolve, reject) => {
      const dataHandlers = []
      const endHandlers = []
      const req = {
        method,
        url: path,
        headers: { host: '127.0.0.1:3080', ...headers },
        socket: { remoteAddress, localAddress: '127.0.0.1', localPort: 3080 },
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

  const desktopUa = 'Mozilla/5.0 @deepseek-ai/dsh-desktop/0.3.0-rc.4 Electron/44.11.5'
  const browserUa = 'Mozilla/5.0 Chrome/152.0.0.0 Safari/537.36'

  await apply(ctx, {
    proxyConfigPath: join(dir, 'reverse-proxy.json'),
    auditFilePath: join(dir, 'audit.jsonl'),
    sessionsFilePath: join(dir, 'sessions.jsonl'),
  })

  try {
    // 1) Configure password auth -> default allowNativeToken is true
    const pw = 'Str0ng!Pass99'
    const cfg1 = await invoke('/dsh-webui-auth/configure', {
      method: 'POST',
      headers: { 'user-agent': desktopUa },
      body: { username: 'admin', password: pw, ttl: 12 },
    })
    assert.equal(cfg1.json.ok, true)
    assert.equal(cfg1.json.allowNativeToken, true)
    assert.match(cfg1.json.clientToken, /^[0-9a-f]{48}$/)

    const st1 = await invoke('/dsh-webui-auth/status', { headers: { 'user-agent': desktopUa } })
    assert.equal(st1.json.allowNativeToken, true)
    assert.equal(st1.json.isDesktopShell, true)

    // 2) Desktop session-verify succeeds for valid token and rejects non-desktop callers
    const vOk = await invoke('/dsh-webui-auth/session-verify', {
      method: 'POST',
      headers: { 'user-agent': desktopUa },
      body: { token: cfg1.json.clientToken },
    })
    assert.equal(vOk.json.ok, true)
    assert.equal(vOk.json.username, 'admin')

    const vBrowser = await invoke('/dsh-webui-auth/session-verify', {
      method: 'POST',
      headers: { 'user-agent': browserUa },
      body: { token: cfg1.json.clientToken },
    })
    assert.equal(vBrowser.status, 403)

    // 3) Regular browser login does NOT expose clientToken in JSON body, and sets bound cookie
    const browserLogin = await invoke('/dsh-webui-auth/login', {
      method: 'POST',
      headers: { 'user-agent': browserUa },
      body: { username: 'admin', password: pw },
    })
    assert.equal(browserLogin.json.ok, true)
    assert.equal(browserLogin.json.clientToken, undefined)
    const loginCookies = [].concat(browserLogin.headers['set-cookie'] || [])
    assert.ok(loginCookies.some((c) => c.startsWith(`${BOUND_COOKIE_NAME}=1`)))
    assert.ok(loginCookies.some((c) => c.startsWith(`${COOKIE_NAME}=`)))

    // 4) Desktop logout with body token revokes session and sets reauth=logout + clears all dsh-auth-* cookies
    const out = await invoke('/dsh-webui-auth/logout', {
      method: 'POST',
      headers: { 'user-agent': desktopUa, cookie: 'dsh-auth-aaa=1; dsh-auth-bbb=2' },
      body: { token: cfg1.json.clientToken },
    })
    assert.equal(out.json.ok, true)
    const outCookies = [].concat(out.headers['set-cookie'] || [])
    assert.ok(outCookies.some((c) => c.startsWith(`${REAUTH_COOKIE_NAME}=logout`)))
    assert.ok(outCookies.some((c) => c.startsWith('dsh-auth-aaa=; Max-Age=0')))
    assert.ok(outCookies.some((c) => c.startsWith('dsh-auth-bbb=; Max-Age=0')))

    const vAfterLogout = await invoke('/dsh-webui-auth/session-verify', {
      method: 'POST',
      headers: { 'user-agent': desktopUa },
      body: { token: cfg1.json.clientToken },
    })
    assert.equal(vAfterLogout.json.ok, false)

    // 5) Browser request carrying reauth=logout or bound=1 without valid session is blocked even when allowNativeToken=true
    const gate = (listeners.get('webserver/request') || [])[0]
    let passed = false
    let redirStatus = null
    let redirLoc = null
    await gate(
      {
        method: 'GET',
        url: '/',
        headers: { accept: 'text/html', cookie: `${REAUTH_COOKIE_NAME}=logout; dsh-auth-aaa=1`, 'user-agent': browserUa },
        socket: { remoteAddress: '127.0.0.1' },
      },
      {
        writeHead(s, h) { redirStatus = s; redirLoc = h.location },
        end() {},
      },
      async () => { passed = true },
    )
    assert.equal(passed, false)
    assert.equal(redirStatus, 302)
    assert.equal(redirLoc, '/dsh-webui-auth/login?reason=logout')

    // 6) Disable allowNativeToken -> native-token WebSocket upgrade for browser is rejected with 401
    const cfg2 = await invoke('/dsh-webui-auth/configure', {
      method: 'POST',
      headers: { 'user-agent': desktopUa },
      body: { username: 'admin', password: '', current: pw, ttl: 12, allowNativeToken: false },
    })
    assert.equal(cfg2.json.ok, true)
    assert.equal(cfg2.json.allowNativeToken, false)

    const wsGate = (listeners.get('webserver/upgrade') || [])[0]
    let wsNext = false
    let wsWritten = ''
    let wsDestroyed = false
    await wsGate(
      { headers: { 'user-agent': browserUa }, socket: { remoteAddress: '127.0.0.1' } },
      { writable: true, destroyed: false, end(s) { wsWritten += s }, destroy() { wsDestroyed = true } },
      Buffer.alloc(0),
      nativePeer,
      async () => { wsNext = true },
    )
    assert.equal(wsNext, false)
    assert.match(wsWritten, /401 Unauthorized/)
    assert.equal(wsDestroyed, true)

    // 7) Direct local Electron main process WebSocket upgrade (Node/undici sends sec-fetch-mode: websocket) passes when allowNativeToken=false
    let wsMainNext = false
    let wsMainDestroyed = false
    await wsGate(
      { headers: { 'user-agent': 'node', 'sec-fetch-mode': 'websocket' }, socket: { remoteAddress: '127.0.0.1' } },
      { writable: true, destroyed: false, end() {}, destroy() { wsMainDestroyed = true } },
      Buffer.alloc(0),
      nativePeer,
      async () => { wsMainNext = true },
    )
    assert.equal(wsMainNext, true)
    assert.equal(wsMainDestroyed, false)

    assert.equal(clearAllCoreAuthCookies({ headers: { host: '127.0.0.1:3080', cookie: 'dsh-auth-x=1; dsh-auth-y=2' } }, false).length, 2)
  } finally {
    for (const d of disposers) await d()
    rmSync(dir, { recursive: true, force: true })
  }
})
