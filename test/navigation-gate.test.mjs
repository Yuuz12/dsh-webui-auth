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
