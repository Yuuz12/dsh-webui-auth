import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { SessionPeerManager } from '../lib/session-peers.js'

function makeFakePeer(id) {
  const ac = new AbortController()
  let disposed = 0
  return {
    id,
    signal: ac.signal,
    get disposedCount() { return disposed },
    async dispose() {
      disposed++
      if (!ac.signal.aborted) ac.abort(new Error('disposed'))
    },
    abortExternally() {
      if (!ac.signal.aborted) ac.abort(new Error('external'))
    },
  }
}

function makeFakeSocket() {
  const sock = new EventEmitter()
  sock.destroyed = false
  sock.destroyCount = 0
  sock.destroy = () => {
    if (sock.destroyed) return
    sock.destroyed = true
    sock.destroyCount++
    sock.emit('close')
  }
  return sock
}

test('getOrCreate creates once per session and reuses live Peer', () => {
  let seq = 0
  const mgr = new SessionPeerManager({ createPeer: () => makeFakePeer(`p-${++seq}`) })

  const p1 = mgr.getOrCreate('sid-1')
  const p1Again = mgr.getOrCreate('sid-1')
  const p2 = mgr.getOrCreate('sid-2')

  assert.equal(p1, p1Again)
  assert.notEqual(p1, p2)
  assert.equal(mgr.size, 2)
  assert.equal(mgr.owns(p1), true)
  assert.equal(mgr.owns(makeFakePeer('foreign')), false)
})

test('revoke disposes Peer and destroys tracked upgrade sockets', async () => {
  let seq = 0
  const mgr = new SessionPeerManager({ createPeer: () => makeFakePeer(`p-${++seq}`) })
  const peer = mgr.getOrCreate('sid-1')
  const sock = makeFakeSocket()
  const foreignSock = makeFakeSocket()

  assert.equal(mgr.trackUpgrade(peer, sock), true)
  assert.equal(mgr.trackUpgrade(makeFakePeer('other'), foreignSock), false)

  await mgr.revoke('sid-1')

  assert.equal(peer.disposedCount, 1)
  assert.equal(peer.signal.aborted, true)
  assert.equal(sock.destroyed, true)
  assert.equal(foreignSock.destroyed, false)
  assert.equal(mgr.size, 0)
  assert.equal(mgr.peek('sid-1'), undefined)
})

test('revokeAllExcept preserves kept session and disposes others', async () => {
  let seq = 0
  const mgr = new SessionPeerManager({ createPeer: () => makeFakePeer(`p-${++seq}`) })
  const p1 = mgr.getOrCreate('keep')
  const p2 = mgr.getOrCreate('drop-1')
  const p3 = mgr.getOrCreate('drop-2')

  await mgr.revokeAllExcept('keep')

  assert.equal(p1.disposedCount, 0)
  assert.equal(p2.disposedCount, 1)
  assert.equal(p3.disposedCount, 1)
  assert.equal(mgr.size, 1)
  assert.equal(mgr.peek('keep'), p1)
})

test('external Peer abort cleans entry, closes sockets, and allows lazy recreation', () => {
  let seq = 0
  const mgr = new SessionPeerManager({ createPeer: () => makeFakePeer(`p-${++seq}`) })
  const p1 = mgr.getOrCreate('sid-1')
  const sock = makeFakeSocket()
  mgr.trackUpgrade(p1, sock)

  p1.abortExternally()

  assert.equal(sock.destroyed, true)
  assert.equal(mgr.peek('sid-1'), undefined)
  const p2 = mgr.getOrCreate('sid-1')
  assert.notEqual(p2, p1)
  assert.equal(p2.signal.aborted, false)
})

test('dispose tears down all Peers and blocks further allocations', async () => {
  let seq = 0
  const mgr = new SessionPeerManager({ createPeer: () => makeFakePeer(`p-${++seq}`) })
  const p1 = mgr.getOrCreate('a')
  const p2 = mgr.getOrCreate('b')

  await mgr.dispose()

  assert.equal(mgr.disposed, true)
  assert.equal(p1.disposedCount, 1)
  assert.equal(p2.disposedCount, 1)
  assert.equal(mgr.getOrCreate('c'), undefined)
})
