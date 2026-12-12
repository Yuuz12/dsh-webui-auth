import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SessionPeerManager } from '../lib/session-peers.js'
import { COOKIE_NAME, PersistentSessions, createAuthProvider } from '../index.js'

function makeFakePeer(id) {
  const ac = new AbortController()
  return {
    id,
    signal: ac.signal,
    disposed: false,
    async dispose() {
      this.disposed = true
      if (!ac.signal.aborted) ac.abort()
    },
  }
}

test('valid cookie authenticates with plain headers and Fetch Headers', () => {
  let seq = 0
  const sessions = new Map([['tok-1', { username: 'admin', expiresAt: Date.now() + 60_000, browser: false }]])
  const peers = new SessionPeerManager({ createPeer: () => makeFakePeer(`p-${++seq}`) })
  const provider = createAuthProvider({
    isEnabled: () => true,
    sessions,
    getPeers: () => peers,
  })

  const peer1 = provider.authenticate({ headers: { cookie: `foo=1; ${COOKIE_NAME}=tok-1` } })
  const peer2 = provider.authenticate({ headers: new Headers({ cookie: `${COOKIE_NAME}=tok-1` }) })

  assert.ok(peer1)
  assert.equal(peer1, peer2)
  assert.equal(seq, 1)
})

test('missing, invalid, or disabled auth returns undefined (coexists with Token provider)', () => {
  let enabled = true
  const sessions = new Map([['tok-1', { username: 'admin', expiresAt: Date.now() + 60_000, browser: false }]])
  const peers = new SessionPeerManager({ createPeer: () => makeFakePeer('p-1') })
  const provider = createAuthProvider({
    isEnabled: () => enabled,
    sessions,
    getPeers: () => peers,
  })

  assert.equal(provider.authenticate({ headers: {} }), undefined)
  assert.equal(provider.authenticate({ headers: { cookie: 'dsh-auth-abc=xyz' } }), undefined)
  assert.equal(provider.authenticate({ headers: { cookie: `${COOKIE_NAME}=wrong` } }), undefined)

  enabled = false
  assert.equal(provider.authenticate({ headers: { cookie: `${COOKIE_NAME}=tok-1` } }), undefined)
})

test('expired session is removed, Peer revoked, and returns undefined', async () => {
  let now = 1000
  const sessions = new Map([['tok-exp', { username: 'admin', expiresAt: 5000, browser: false }]])
  const peers = new SessionPeerManager({ createPeer: () => makeFakePeer('p-exp') })
  const provider = createAuthProvider({
    isEnabled: () => true,
    sessions,
    getPeers: () => peers,
    now: () => now,
  })

  const peer = provider.authenticate({ headers: { cookie: `${COOKIE_NAME}=tok-exp` } })
  assert.ok(peer)

  now = 6000
  const after = provider.authenticate({ headers: { cookie: `${COOKIE_NAME}=tok-exp` } })
  assert.equal(after, undefined)
  assert.equal(sessions.has('tok-exp'), false)
  // wait a microtask for async revoke
  await Promise.resolve()
  assert.equal(peer.disposed, true)
})

test('browser session slides expiresAt forward on hit', () => {
  let now = 10_000
  const sess = { username: 'admin', expiresAt: 20_000, browser: true }
  const sessions = new Map([['tok-b', sess]])
  const peers = new SessionPeerManager({ createPeer: () => makeFakePeer('p-b') })
  const provider = createAuthProvider({
    isEnabled: () => true,
    sessions,
    getPeers: () => peers,
    browserTtlMs: 30_000,
    now: () => now,
  })

  assert.ok(provider.authenticate({ headers: { cookie: `${COOKIE_NAME}=tok-b` } }))
  assert.equal(sess.expiresAt, 40_000)
})

test('restarted PersistentSessions lazily creates Peer on first request', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wua-sess-'))
  try {
    const file = join(dir, 'sessions.jsonl')
    const writer = new PersistentSessions(file)
    writer.set('persisted-sid', { username: 'admin', expiresAt: Date.now() + 60_000, browser: false })

    // Simulate host restart: fresh PersistentSessions + fresh empty SessionPeerManager
    const reader = new PersistentSessions(file)
    reader.load()
    const peers = new SessionPeerManager({ createPeer: () => makeFakePeer('p-restarted') })
    const provider = createAuthProvider({
      isEnabled: () => true,
      sessions: reader,
      getPeers: () => peers,
    })

    assert.equal(peers.size, 0)
    const peer = provider.authenticate({ headers: { cookie: `${COOKIE_NAME}=persisted-sid` } })
    assert.ok(peer)
    assert.equal(peer.id, 'p-restarted')
    assert.equal(peers.size, 1)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
