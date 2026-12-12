import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { apply, coreAuthCookieName, clearCoreAuthCookieIfPresent } from '../index.js'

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

  const ctx = {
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
        const sub = Object.create(ctx)
        for (const k of deps) sub[k] = services.get(k)
        cb(sub)
      }
    },
  }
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
    assert.equal(byPath.get('/dsh-webui-auth/audit')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/configure')?.auth, 'required')
    assert.equal(byPath.get('/dsh-webui-auth/disable')?.auth, 'required')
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
