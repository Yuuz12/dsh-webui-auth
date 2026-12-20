import test from 'node:test'
import assert from 'node:assert/strict'
import { createNavigationGate, sanitizeNextPath, isNavigationRequest } from '../index.js'

function makeRes() {
  return {
    destroyed: false,
    status: null,
    headers: null,
    ended: false,
    writeHead(status, headers) {
      this.status = status
      this.headers = headers
    },
    end() {
      this.ended = true
    },
  }
}

test('sanitizeNextPath prevents open redirects and login self-loops', () => {
  assert.equal(sanitizeNextPath('/'), '/')
  assert.equal(sanitizeNextPath('/chat/123?tab=1#top'), '/chat/123?tab=1#top')
  assert.equal(sanitizeNextPath('//evil.com'), '/')
  assert.equal(sanitizeNextPath('https://evil.com/x'), '/')
  assert.equal(sanitizeNextPath('/\\evil.com'), '/')
  assert.equal(sanitizeNextPath('/dsh-webui-auth/login'), '/')
  assert.equal(sanitizeNextPath('/dsh-webui-auth/setup'), '/')
  assert.equal(sanitizeNextPath('/ok\r\nSet-Cookie: bad'), '/')
  assert.equal(sanitizeNextPath(null), '/')
})

test('isNavigationRequest matches top-level HTML GET/HEAD only', () => {
  assert.equal(isNavigationRequest({ method: 'GET', headers: { accept: 'text/html,application/xhtml+xml' } }), true)
  assert.equal(isNavigationRequest({ method: 'HEAD', headers: { accept: 'text/html' } }), true)
  assert.equal(isNavigationRequest({ method: 'GET', headers: { accept: 'text/html', 'sec-fetch-dest': 'document' } }), true)
  assert.equal(isNavigationRequest({ method: 'GET', headers: { accept: 'text/html', 'sec-fetch-dest': 'empty' } }), false)
  assert.equal(isNavigationRequest({ method: 'POST', headers: { accept: 'text/html' } }), false)
  assert.equal(isNavigationRequest({ method: 'GET', headers: { accept: 'application/json' } }), false)
  assert.equal(isNavigationRequest({ method: 'GET', headers: { accept: '*/*' } }), false)
})

test('anonymous HTML navigation redirects 302 to login (with next when non-root)', async () => {
  const gate = createNavigationGate({
    isActive: () => true,
    isDisabled: () => false,
    hasValidPluginSession: () => false,
    getConnection: () => ({ admit: () => ({ rejection: 401 }) }),
  })

  const resRoot = makeRes()
  let nextCalled = false
  await gate({ method: 'GET', url: '/', headers: { accept: 'text/html' } }, resRoot, async () => { nextCalled = true })
  assert.equal(nextCalled, false)
  assert.equal(resRoot.status, 302)
  assert.equal(resRoot.headers.location, '/dsh-webui-auth/login')

  const resDeep = makeRes()
  await gate({ method: 'GET', url: '/sessions/42?x=1', headers: { accept: 'text/html' } }, resDeep, async () => { nextCalled = true })
  assert.equal(resDeep.status, 302)
  assert.equal(resDeep.headers.location, '/dsh-webui-auth/login?next=%2Fsessions%2F42%3Fx%3D1')
})

test('passes through ?token=, /dsh-webui-auth/*, /api, plugin session, core Token session, and 403 fence', async () => {
  const cases = [
    { name: 'token query', req: { method: 'GET', url: '/?token=abc', headers: { accept: 'text/html' } } },
    { name: 'plugin login', req: { method: 'GET', url: '/dsh-webui-auth/login', headers: { accept: 'text/html' } } },
    { name: 'api json', req: { method: 'GET', url: '/api/ping', headers: { accept: 'application/json' } } },
    { name: 'plugin session', req: { method: 'GET', url: '/', headers: { accept: 'text/html' } }, hasPlugin: true },
    { name: 'core token peer', req: { method: 'GET', url: '/', headers: { accept: 'text/html' } }, admit: { peer: { signal: { aborted: false } } } },
    { name: 'untrusted host 403', req: { method: 'GET', url: '/', headers: { accept: 'text/html' } }, admit: { rejection: 403 } },
    { name: 'inactive (old core)', req: { method: 'GET', url: '/', headers: { accept: 'text/html' } }, active: false },
    { name: 'explicitly disabled', req: { method: 'GET', url: '/', headers: { accept: 'text/html' } }, disabled: true },
  ]

  for (const c of cases) {
    const gate = createNavigationGate({
      isActive: () => c.active !== false,
      isDisabled: () => c.disabled === true,
      hasValidPluginSession: () => c.hasPlugin === true,
      getConnection: () => ({ admit: () => c.admit || { rejection: 401 } }),
    })
    const res = makeRes()
    let nextCalled = false
    await gate(c.req, res, async () => { nextCalled = true })
    assert.equal(nextCalled, true, `expected next() for case: ${c.name}`)
    assert.equal(res.status, null, `expected no redirect for case: ${c.name}`)
  }
})

test('explicit logout or expired password session forces password login regardless of native token', async () => {
  for (const reason of ['logout', 'expired']) {
    const gate = createNavigationGate({
      isActive: () => true,
      isDisabled: () => false,
      isEnabled: () => true,
      allowNativeToken: () => true,
      hasValidPluginSession: () => false,
      getReauthReason: () => reason,
      getConnection: () => ({ admit: () => ({ peer: { signal: { aborted: false } } }) }),
    })

    // HTML navigation with native Token peer AND ?token= must redirect to login with reason (token stripped)
    const resNav = makeRes()
    let nextCalled = false
    await gate(
      { method: 'GET', url: '/chat/1?token=secret-launch&tab=2', headers: { accept: 'text/html' } },
      resNav,
      async () => { nextCalled = true },
    )
    assert.equal(nextCalled, false)
    assert.equal(resNav.status, 302)
    assert.equal(resNav.headers.location, `/dsh-webui-auth/login?reason=${reason}&next=%2Fchat%2F1%3Ftab%3D2`)

    // Non-navigation /api/* request must return 401 reauth-required instead of falling back to native token
    const resApi = makeRes()
    await gate(
      { method: 'GET', url: '/api/sessions', headers: { accept: 'application/json' } },
      resApi,
      async () => { nextCalled = true },
    )
    assert.equal(nextCalled, false)
    assert.equal(resApi.status, 401)
  }
})

test('disabling allowNativeToken blocks browser ?token=, native Token peers, and non-desktop /api while preserving 403 fence and Desktop shell boot', async () => {
  const gate = createNavigationGate({
    isActive: () => true,
    isDisabled: () => false,
    isEnabled: () => true,
    allowNativeToken: () => false,
    hasValidPluginSession: () => false,
    getReauthReason: () => null,
    isDesktopShell: (req) => String(req?.headers?.['user-agent'] || '').includes('dsh-desktop'),
    isDirectLocal: (req) => req?.socket?.remoteAddress === '127.0.0.1',
    getConnection: () => ({ admit: () => ({ peer: { signal: { aborted: false } } }) }),
  })

  // 1) Browser HTML ?token= rejected -> 302 login
  const resTokenNav = makeRes()
  let nextCalled = false
  await gate({ method: 'GET', url: '/?token=abc', headers: { accept: 'text/html' } }, resTokenNav, async () => { nextCalled = true })
  assert.equal(nextCalled, false)
  assert.equal(resTokenNav.status, 302)
  assert.equal(resTokenNav.headers.location, '/dsh-webui-auth/login')

  // 2) Browser /api/* with native token rejected -> 401
  const resApi = makeRes()
  await gate({ method: 'GET', url: '/api/ping', headers: { accept: 'application/json', 'user-agent': 'Mozilla/5.0 Chrome/150' } }, resApi, async () => { nextCalled = true })
  assert.equal(nextCalled, false)
  assert.equal(resApi.status, 401)

  // 3) Direct local Electron main boot fetch('/?token=...') passes through so Desktop does not crash on boot
  const resBoot = makeRes()
  await gate(
    { method: 'GET', url: '/?token=launch', headers: { accept: '*/*', 'user-agent': 'node' }, socket: { remoteAddress: '127.0.0.1' } },
    resBoot,
    async () => { nextCalled = true },
  )
  assert.equal(nextCalled, true)

  // 4) Direct local Desktop shell /api/* passes transport (guarded by Desktop UI Lock + /session-verify)
  nextCalled = false
  const resDesktopApi = makeRes()
  await gate(
    { method: 'GET', url: '/api/ping', headers: { accept: 'application/json', 'user-agent': '@deepseek-ai/dsh-desktop/0.3.0-rc.4' }, socket: { remoteAddress: '127.0.0.1' } },
    resDesktopApi,
    async () => { nextCalled = true },
  )
  assert.equal(nextCalled, true)

  // 5) Core 403 untrusted-host fence is still preserved
  const fenceGate = createNavigationGate({
    isActive: () => true,
    isDisabled: () => false,
    isEnabled: () => true,
    allowNativeToken: () => false,
    hasValidPluginSession: () => false,
    getConnection: () => ({ admit: () => ({ rejection: 403 }) }),
  })
  nextCalled = false
  await fenceGate({ method: 'GET', url: '/', headers: { accept: 'text/html' } }, makeRes(), async () => { nextCalled = true })
  assert.equal(nextCalled, true)
})
