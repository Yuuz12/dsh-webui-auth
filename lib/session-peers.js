/**
 * 会话 → Peer 生命周期管理器（DSH >= 0.3.0-rc.1）。
 *
 * 每个有效的 dsh-webui-auth 会话对应一个按需创建并复用的 owner PeerScope：
 * - 登录或重启后首次命中时懒创建（不持久化 Peer 本身）；
 * - 跟踪该 Peer 建立的 WebSocket upgrade socket；
 * - 登出、会话过期、修改凭据或插件卸载时销毁关联 socket 并调用 peer.dispose()，
 *   确保旧会话的 HTTP / RPC / WebSocket 连接立即失效。
 */

export class SessionPeerManager {
  /**
   * @param {{
   *   createPeer: () => { id?: string, signal?: AbortSignal, dispose: () => Promise<void> | void },
   *   logger?: { warn?: (msg: string, ...args: unknown[]) => void },
   * }} options
   */
  constructor(options) {
    if (!options || typeof options.createPeer !== 'function') {
      throw new TypeError('SessionPeerManager requires a createPeer function')
    }
    this._createPeer = options.createPeer
    this._logger = options.logger || null
    /** @type {Map<string, { peer: any, sockets: Set<any> }>} */
    this._entries = new Map()
    /** @type {WeakMap<object, string>} */
    this._peerToSession = new WeakMap()
    this._disposed = false
  }

  get size() {
    return this._entries.size
  }

  get disposed() {
    return this._disposed
  }

  /** 是否由本管理器创建且仍处于存活映射中。 */
  owns(peer) {
    if (!peer || typeof peer !== 'object') return false
    const sid = this._peerToSession.get(peer)
    if (sid === undefined) return false
    const entry = this._entries.get(sid)
    return entry !== undefined && entry.peer === peer
  }

  /** 读取当前存活的 Peer（不新建）；已 abort 的会自动清理并返回 undefined。 */
  peek(sessionId) {
    if (this._disposed || typeof sessionId !== 'string' || !sessionId) return undefined
    const entry = this._entries.get(sessionId)
    if (!entry) return undefined
    if (entry.peer.signal && entry.peer.signal.aborted) {
      this._entries.delete(sessionId)
      this._destroySockets(entry.sockets)
      return undefined
    }
    return entry.peer
  }

  /** 获取会话对应的存活 Peer；不存在或已中止时按需新建。 */
  getOrCreate(sessionId) {
    if (this._disposed || typeof sessionId !== 'string' || !sessionId) return undefined
    const existing = this.peek(sessionId)
    if (existing !== undefined) return existing

    const peer = this._createPeer()
    if (!peer) return undefined
    const entry = { peer, sockets: new Set() }
    this._entries.set(sessionId, entry)
    this._peerToSession.set(peer, sessionId)

    if (peer.signal && typeof peer.signal.addEventListener === 'function') {
      peer.signal.addEventListener('abort', () => {
        if (this._entries.get(sessionId) === entry) {
          this._entries.delete(sessionId)
        }
        this._destroySockets(entry.sockets)
      }, { once: true })
    }
    return peer
  }

  /**
   * 跟踪由本管理器 Peer 认证通过的 WebSocket upgrade socket。
   * 返回 true 表示属于本管理器（若 Peer 已失效则会立刻销毁 socket）。
   */
  trackUpgrade(peer, socket) {
    if (!peer || !socket || typeof peer !== 'object') return false
    const sid = this._peerToSession.get(peer)
    if (sid === undefined) return false
    const entry = this._entries.get(sid)
    if (this._disposed || !entry || entry.peer !== peer || (peer.signal && peer.signal.aborted)) {
      this._safeDestroy(socket)
      return true
    }
    entry.sockets.add(socket)
    if (typeof socket.once === 'function') {
      socket.once('close', () => {
        entry.sockets.delete(socket)
      })
    }
    return true
  }

  /** 吊销单个会话：立刻断开关联的 WebSocket 并释放 Peer。 */
  async revoke(sessionId) {
    const entry = this._entries.get(sessionId)
    if (!entry) return
    this._entries.delete(sessionId)
    this._destroySockets(entry.sockets)
    await this._safeDispose(entry.peer)
  }

  /** 吊销除 keepSessionId 之外的全部会话（修改密码/凭据时调用）。 */
  async revokeAllExcept(keepSessionId) {
    const tasks = []
    for (const sid of [...this._entries.keys()]) {
      if (sid !== keepSessionId) {
        tasks.push(this.revoke(sid))
      }
    }
    await Promise.allSettled(tasks)
  }

  /** 吊销全部会话但管理器仍可继续使用（禁用认证时调用）。 */
  async revokeAll() {
    const tasks = []
    for (const sid of [...this._entries.keys()]) {
      tasks.push(this.revoke(sid))
    }
    await Promise.allSettled(tasks)
  }

  /** 插件卸载或 connection 重载时彻底释放管理器。 */
  async dispose() {
    if (this._disposed) return
    this._disposed = true
    await this.revokeAll()
  }

  _destroySockets(sockets) {
    for (const socket of [...sockets]) {
      sockets.delete(socket)
      this._safeDestroy(socket)
    }
  }

  _safeDestroy(socket) {
    try {
      if (socket && !socket.destroyed && typeof socket.destroy === 'function') {
        socket.destroy()
      }
    } catch (e) { /* ignore */ }
  }

  async _safeDispose(peer) {
    if (!peer || typeof peer.dispose !== 'function') return
    try {
      await peer.dispose()
    } catch (e) {
      try {
        if (this._logger && typeof this._logger.warn === 'function') {
          this._logger.warn('[dsh-webui-auth] peer dispose failed: ' + (e && e.message ? e.message : String(e)))
        }
      } catch (err) { /* ignore */ }
    }
  }
}
