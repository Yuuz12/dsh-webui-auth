/**
 * dsh-webui-auth (0.4.0) — persistent WebUI password authentication plugin
 * for DeepSeek Harness (DSH >= 0.3.0-rc.1).
 *
 * Uses only public DSH 0.3.0+ extension points (zero core file patching, zero
 * private webServer field access, zero route-handler monkey-patching):
 *
 *   - `connection.authentication.register(...)`: authenticates requests carrying
 *     a valid `dsh_wua_session` cookie and returns the session's live owner Peer.
 *     Coexists with core's built-in Token provider (returns `undefined` when no
 *     plugin session matches so Token auth / QR pairing continues to work).
 *   - `webServer.register({ auth: 'anonymous' | 'required', ... })`: explicit
 *     per-route admission policy.
 *   - `webserver/request` waterfall: redirects unauthenticated browser HTML
 *     navigations to `/dsh-webui-auth/login` while letting `?token=` exchanges,
 *     already-authenticated sessions (plugin or core Token), and non-navigation
 *     API/asset requests pass straight to core admission.
 *   - `webserver/upgrade` waterfall: tracks upgraded WebSocket sockets owned by
 *     plugin Peers so logout / password change / expiry immediately closes them.
 *   - `webserver/entry-url`: announces `/dsh-webui-auth/login` (`open: false`).
 *
 * Retained security hardening:
 *   H1. First-run setup requires a per-boot random setup token printed to the
 *       host log (and written 0600 to DATA_DIR/setup-token).
 *   H3. Sessions persist across restarts in JSONL (0600); Peers are lazily
 *       re-created on first authenticated request after restart.
 *   H4. Per-IP login rate limiting (returns HTTP 429; honors CF-Connecting-IP /
 *       X-Forwarded-For only from loopback reverse proxies).
 *   H5. Audit log stores HMAC-SHA256 pseudonymized IPs + /24 or /64 prefixes.
 */

import { randomBytes, scrypt as scryptCb, timingSafeEqual, createHmac, createHash } from "node:crypto";
import { readFileSync, writeFileSync, appendFileSync, accessSync, mkdirSync, unlinkSync, constants as fsConstants } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve as resolvePath } from "node:path";
import { promisify } from "node:util";
import { SessionPeerManager } from "./lib/session-peers.js";

export const name = 'dsh-webui-auth'

// 只强注入 webServer 与 fs，对 connection.authentication 用 ctx.inject 可选注入，
// 从而在 <=0.2.x 旧内核上也能明确记录「unsupported core」而不是静默卡在 pending。
export const inject = ['webServer', 'fs']

// ---------------- 密码哈希：scrypt（与上游相同的参数与存储格式） ----------------

const SCRYPT_N = 32768
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_KEYLEN = 64
const SCRYPT_MAXMEM = 64 * 1024 * 1024
const SCRYPT_PREFIX = 'scrypt:'

const scrypt = promisify(scryptCb)

async function hashPassword(password) {
  const salt = randomBytes(16).toString('base64')
  const derived = await scrypt(password, salt, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM })
  return SCRYPT_PREFIX + SCRYPT_N + ':' + SCRYPT_R + ':' + SCRYPT_P + ':' + salt + ':' + derived.toString('base64')
}

async function verifyPassword(password, stored) {
  if (typeof stored !== 'string' || !stored.startsWith(SCRYPT_PREFIX)) return false
  const parts = stored.split(':')
  if (parts.length !== 6) return false
  const n = Number(parts[1])
  const r = Number(parts[2])
  const p = Number(parts[3])
  const salt = parts[4]
  let expected = null
  try { expected = Buffer.from(parts[5], 'base64') } catch (e) { return false }
  if (!Number.isInteger(n) || n < 1024 || !Number.isInteger(r) || r < 1 || !Number.isInteger(p) || p < 1 || !expected || expected.length === 0) return false
  try {
    const derived = await scrypt(password, salt, expected.length, { N: n, r, p, maxmem: SCRYPT_MAXMEM })
    return timingSafeEqual(derived, expected)
  } catch (e) {
    return false
  }
}

let dummyHashPromise = null
function dummyHash() {
  if (dummyHashPromise === null) {
    dummyHashPromise = hashPassword(randomBytes(8).toString('hex')).catch((e) => {
      dummyHashPromise = null
      throw e
    })
  }
  return dummyHashPromise
}
async function dummyVerify(password) {
  const h = await dummyHash()
  return verifyPassword(password, h)
}

// ---------------- 数据目录与文件 ----------------

function pluginDir() {
  try {
    let url = import.meta.url
    const q = url.indexOf('?')
    if (q !== -1) url = url.slice(0, q)
    const h = url.indexOf('#')
    if (h !== -1) url = url.slice(0, h)
    if (url.startsWith('file://')) {
      let p = url.slice('file://'.length)
      if (/^\/[A-Za-z]:\//.test(p)) p = p.slice(1)
      p = decodeURIComponent(p)
      const slash = p.lastIndexOf('/')
      if (slash > 0) return p.slice(0, slash)
    }
  } catch (e) { /* fall through to the home fallback */ }
  return null
}

function legacyHomeDir() {
  const home = process.env.DSH_HOME
    || ((process.env.USERPROFILE || process.env.HOME || '.') + '/.dsh')
  return home.replace(/\\/g, '/').replace(/\/+$/, '') + '/dsh-webui-auth'
}

function resolveDataDirFrom(dir) {
  if (dir) {
    const norm = dir.replace(/\\/g, '/')
    const cut = norm.indexOf('/node_modules/')
    if (cut !== -1) {
      const root = norm.slice(0, cut) || '/'
      const dataDir = root + '/.dsh-webui-auth'
      try {
        mkdirSync(dataDir, { recursive: true })
        accessSync(dataDir, fsConstants.W_OK)
        return dataDir
      } catch (e) { /* 上级目录不可写：继续走回退链 */ }
    }
  }
  if (dir) {
    try {
      accessSync(dir, fsConstants.W_OK)
      return dir
    } catch (e) { /* store/只读目录：回退 */ }
  }
  return legacyHomeDir()
}

const MODULE_DIR = pluginDir()
const DATA_DIR = resolveDataDirFrom(MODULE_DIR)

function configPath() {
  return DATA_DIR + '/dsh-webui-auth.json'
}

/** H3: 会话持久化文件（JSONL，一行一个会话）。 */
function sessionsPath() {
  return DATA_DIR + '/sessions.jsonl'
}

/** H5: HMAC 密钥文件，用于审计 IP 的假名化。 */
function hmacKeyPath() {
  return DATA_DIR + '/audit-hmac-key'
}

function ensureDataDir() {
  try {
    mkdirSync(DATA_DIR, { recursive: true })
  } catch (e) { /* 目录存在或创建失败：后续写入会报错并被上层捕获 */ }
}

async function readCredentials(ctx) {
  let raw = null
  try {
    const target = await ctx.fs.resolve(configPath())
    raw = await ctx.fs.readText(target)
  } catch (e) {
    raw = null
  }
  let parsed = null
  if (raw) {
    try { parsed = JSON.parse(raw) } catch (e) { parsed = null }
  }
  if (parsed && typeof parsed === 'object') return parsed
  return null
}

async function writeCredentials(ctx, creds) {
  ensureDataDir()
  const target = await ctx.fs.resolve(configPath())
  await ctx.fs.writeText(target, JSON.stringify(creds), undefined, undefined, { mode: 'danger-full-access' })
}

function isEnabled(creds) {
  return !!(creds && typeof creds.username === 'string' && typeof creds.hash === 'string')
}

function isExplicitlyDisabled(creds) {
  return !!(creds && creds.enabled === false && !isEnabled(creds))
}

const USERNAME_RE = /^[A-Za-z0-9_-]{3,32}$/

function usernameError(username) {
  if (typeof username !== 'string' || !USERNAME_RE.test(username)) {
    return '用户名需为 3-32 位字母、数字、下划线或连字符'
  }
  return null
}

// ---------------- 审计日志（H5：IP 假名化） ----------------

const AUDIT_FILE = 'audit.jsonl'

function auditFileForCli() {
  return DATA_DIR + '/' + AUDIT_FILE
}

async function auditFilePath(ctx) {
  try {
    const r = await ctx.fs.resolve(DATA_DIR + '/' + AUDIT_FILE)
    if (r && typeof r.displayPath === 'string') return r.displayPath
    if (r && typeof r.targetKey === 'string') return r.targetKey
  } catch (e) { /* fall through */ }
  return DATA_DIR + '/' + AUDIT_FILE
}

let auditHmacKeyCache = null
function auditHmacKey() {
  if (auditHmacKeyCache !== null) return auditHmacKeyCache
  const kp = hmacKeyPath()
  try {
    const existing = readFileSync(kp, 'utf8').trim()
    if (existing.length >= 32) {
      auditHmacKeyCache = existing
      return existing
    }
  } catch (e) { /* not present yet */ }
  ensureDataDir()
  const key = randomBytes(32).toString('hex')
  try {
    writeFileSync(kp, key + '\n', { mode: 0o600 })
    auditHmacKeyCache = key
    return key
  } catch (e) {
    auditHmacKeyCache = 'fallback-key-unavailable-' + key.slice(0, 8)
    return auditHmacKeyCache
  }
}

function anonymizeIp(ip) {
  if (!ip || typeof ip !== 'string') return null
  let pseudo = null
  try {
    pseudo = createHmac('sha256', auditHmacKey()).update(ip).digest('hex').slice(0, 8)
  } catch (e) {
    pseudo = 'err'
  }
  let v = ip
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(ip)
  if (mapped) v = mapped[1]
  let net = null
  if (v.includes('.')) {
    const parts = v.split('.').slice(0, 3).join('.')
    net = parts + '.0/24'
  } else {
    const groups = v.split(':').slice(0, 4).join(':')
    net = groups + '::/64'
  }
  return `hmac:${pseudo}|${net}`
}

async function auditLog(ctx, event, fields) {
  let target = null
  try {
    target = await auditFilePath(ctx)
    if (!target) return
    ensureDataDir()
    const entry = { ts: new Date().toISOString(), event }
    for (const key of Object.keys(fields || {})) {
      let v = fields[key]
      if (v === undefined) continue
      if (key === 'ip' && typeof v === 'string') v = anonymizeIp(v)
      entry[key] = (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') ? v : String(v)
    }
    appendFileSync(target, JSON.stringify(entry) + '\n', 'utf8')
  } catch (e) {
    try {
      ctx.logger.warn('[dsh-webui-auth] audit write failed: ' + (e && e.message ? e.message : String(e)))
    } catch (err) { /* ignore */ }
  }
}

function requestMeta(req) {
  let ip = null
  try { ip = req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress) : null } catch (e) { /* ignore */ }
  if (ip && (ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1')) {
    try {
      const cf = readHeader(req.headers, 'cf-connecting-ip')
      if (cf && cf.trim()) {
        ip = cf.trim()
      } else {
        const xff = readHeader(req.headers, 'x-forwarded-for')
        if (xff && xff.trim()) {
          ip = xff.split(',')[0].trim() || ip
        }
      }
    } catch (e) { /* keep socket address */ }
  }
  let ua = null
  try { ua = readHeader(req.headers, 'user-agent') || null } catch (e) { /* ignore */ }
  return { ip, ua }
}

async function readAuditEntries(ctx, limit) {
  let target = null
  try {
    target = await auditFilePath(ctx)
    if (!target) return []
    const lines = readFileSync(target, 'utf8').split('\n').filter((l) => l.trim())
    const out = []
    for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
      try { out.push(JSON.parse(lines[i])) } catch (e) { /* skip malformed line */ }
    }
    return out
  } catch (e) {
    return []
  }
}

// ---------------- 会话有效期 / 密码强度 ----------------

const TTL_OPTIONS = [0, 1, 12, 24, 72]
const TTL_DEFAULT = 12
const SESSION_BROWSER_TTL_MS = 30 * 60 * 1000

function ttlOf(creds) {
  return (creds && typeof creds.ttl === 'number' && TTL_OPTIONS.includes(creds.ttl)) ? creds.ttl : TTL_DEFAULT
}

const SPECIAL_CHARS = /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]/

function passwordStrength(p) {
  if (typeof p !== 'string' || p.length < 8) return { ok: false, reason: 'length' }
  if (!/[a-z]/.test(p)) return { ok: false, reason: 'lower' }
  if (!/[A-Z]/.test(p)) return { ok: false, reason: 'upper' }
  if (!/[0-9]/.test(p)) return { ok: false, reason: 'digit' }
  if (!SPECIAL_CHARS.test(p)) return { ok: false, reason: 'special' }
  return { ok: true, reason: null }
}

// ---------------- HTTP / Header / Cookie 工具 ----------------

function sendJson(res, status, body) {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
  })
  res.end(text)
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

async function readJsonBody(req, res) {
  const raw = await readBody(req)
  if (!raw.trim()) return {}
  try {
    return JSON.parse(raw)
  } catch (e) {
    sendJson(res, 400, { error: '请求体不是有效 JSON' })
    return null
  }
}

/** 同时兼容 Node IncomingHttpHeaders 与 WHATWG Fetch Headers。 */
function readHeader(headers, name) {
  if (!headers) return null
  if (typeof headers.get === 'function') {
    const v = headers.get(name)
    return typeof v === 'string' ? v : null
  }
  const key = name.toLowerCase()
  const raw = headers[key] !== undefined ? headers[key] : headers[name]
  if (typeof raw === 'string') return raw
  if (Array.isArray(raw)) return raw.join(key === 'cookie' ? '; ' : ', ')
  return null
}

function readCookieValue(req, cookieName) {
  const raw = readHeader(req && req.headers, 'cookie')
  if (!raw) return null
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    if (part.slice(0, eq).trim() === cookieName) return part.slice(eq + 1).trim()
  }
  return null
}

function safeTokenEquals(supplied, expected) {
  const a = createHmac('sha256', 'dsh-webui-auth-token-cmp').update(String(supplied)).digest()
  const b = createHmac('sha256', 'dsh-webui-auth-token-cmp').update(String(expected)).digest()
  return timingSafeEqual(a, b)
}

const COOKIE_NAME = 'dsh_wua_session'

function sessionCookie(token, maxAgeSeconds, secure = false) {
  let c = COOKIE_NAME + '=' + token + '; HttpOnly; SameSite=Lax; Path=/'
  if (maxAgeSeconds !== undefined) c += '; Max-Age=' + maxAgeSeconds
  if (secure) c += '; Secure'
  return c
}

function clearSessionCookie(secure = false) {
  let c = COOKIE_NAME + '=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT'
  if (secure) c += '; Secure'
  return c
}

const CORE_AUTH_COOKIE_PREFIX = 'dsh-auth-'

/** 计算当前请求 authority 对应的 DSH 原生 Token Cookie 名（与 dsh-host-authentication-token 一致）。 */
function coreAuthCookieName(req, secure = false) {
  const host = readHeader(req && req.headers, 'host')
  if (!host || /[\s/\\?#@]/u.test(host)) return null
  let authority = null
  try {
    const url = new URL(`${secure ? 'https:' : 'http:'}//${host}`)
    authority = secure ? url.origin : url.host
  } catch (e) {
    return null
  }
  const digest = createHash('sha256').update(authority).digest('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '')
  return CORE_AUTH_COOKIE_PREFIX + digest
}

/** 若请求携带了当前 Host/端口的 DSH 原生 dsh-auth-* Cookie，返回对应的清除 Set-Cookie 头。 */
function clearCoreAuthCookieIfPresent(req, secure = false) {
  const cookieName = coreAuthCookieName(req, secure)
  if (!cookieName) return null
  if (readCookieValue(req, cookieName) === null) return null
  let c = `${cookieName}=; Max-Age=0; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict`
  if (secure) c += '; Secure'
  return c
}

function setResponseCookies(res, primaryCookie, extraCookie) {
  if (extraCookie) {
    res.setHeader('Set-Cookie', [primaryCookie, extraCookie])
  } else {
    res.setHeader('Set-Cookie', primaryCookie)
  }
}

// ---------------- 导航闸门与认证 Provider（纯构造，便于单测） ----------------

const PLUGIN_PREFIX = '/dsh-webui-auth'

function isPluginPath(pathname) {
  return pathname === PLUGIN_PREFIX || pathname.startsWith(PLUGIN_PREFIX + '/')
}

function hasTokenQuery(urlOrRaw) {
  try {
    const u = urlOrRaw instanceof URL ? urlOrRaw : new URL(String(urlOrRaw || '/'), 'http://dsh.invalid')
    return u.searchParams.has('token')
  } catch (e) {
    return false
  }
}

/**
 * 判断请求是否为浏览器文档导航（仅拦截顶层 HTML 导航，放行 /api、fetch/XHR、资源等）。
 */
function isNavigationRequest(req) {
  const method = typeof req?.method === 'string' ? req.method.toUpperCase() : ''
  if (method !== 'GET' && method !== 'HEAD') return false
  const accept = readHeader(req?.headers, 'accept')
  if (!accept || !accept.toLowerCase().includes('text/html')) return false
  const dest = readHeader(req?.headers, 'sec-fetch-dest')
  if (dest && dest.toLowerCase() !== 'document') return false
  return true
}

/**
 * 清洗登录后回跳路径，杜绝 Open Redirect 与登录页自循环。
 * 只接受站内相对路径（单 `/` 开头，不含反斜杠或控制字符）。
 */
function sanitizeNextPath(raw) {
  if (typeof raw !== 'string') return '/'
  const s = raw.trim()
  if (!s.startsWith('/') || s.startsWith('//') || s.startsWith('/\\')) return '/'
  if (/[\x00-\x1f\x7f\\]/.test(s)) return '/'
  try {
    const u = new URL(s, 'http://dsh.invalid')
    if (u.origin !== 'http://dsh.invalid') return '/'
    if (isPluginPath(u.pathname)) return '/'
    return u.pathname + u.search + u.hash
  } catch (e) {
    return '/'
  }
}

/**
 * 构造注册给 `connection.authentication` 的 Provider。
 * - 只认领携带有效插件会话 Cookie 的请求，返回该会话的 owner Peer；
 * - 未命中/过期/未启用/Peer 不可用时返回 undefined，交由后续 Provider（如内核 Token）处理。
 */
function createAuthProvider({
  isEnabled: checkEnabled,
  sessions,
  getPeers,
  cookieName = COOKIE_NAME,
  browserTtlMs = SESSION_BROWSER_TTL_MS,
  now = () => Date.now(),
}) {
  return {
    authenticate(request) {
      if (!checkEnabled()) return undefined
      const peers = getPeers()
      if (!peers) return undefined
      const sid = readCookieValue(request, cookieName)
      if (!sid) return undefined
      const s = sessions.get(sid)
      if (!s) return undefined
      const t = now()
      if (s.expiresAt <= t) {
        sessions.delete(sid)
        void peers.revoke(sid)
        return undefined
      }
      if (s.browser === true) s.expiresAt = t + browserTtlMs
      return peers.getOrCreate(sid)
    },
  }
}

/**
 * 构造挂在 `webserver/request` 上的导航闸门中间件。
 * - 不支持的新/旧内核（!isActive）或用户显式禁用认证（isDisabled）时直接放行；
 * - 非 HTML 导航、`/dsh-webui-auth/*`、带 `?token=` 均放行；
 * - 已有有效插件会话，或内核 `connection.admit` 已认领（如核心 Token Cookie）或判 403（来源栅栏）均放行；
 * - 其余未认证浏览器导航 302 至 `/dsh-webui-auth/login`。
 */
function createNavigationGate({
  isActive,
  isDisabled,
  hasValidPluginSession,
  getConnection,
}) {
  return async function navigationGate(req, res, next) {
    if (!isActive() || isDisabled()) {
      await next()
      return
    }
    if (req?.socket?.destroyed || res?.destroyed) return
    if (!isNavigationRequest(req)) {
      await next()
      return
    }
    let url = null
    try {
      url = new URL(req.url || '/', 'http://dsh.invalid')
    } catch (e) {
      await next()
      return
    }
    if (isPluginPath(url.pathname) || hasTokenQuery(url)) {
      await next()
      return
    }
    if (hasValidPluginSession(req)) {
      await next()
      return
    }
    // 保留内核 Token 登录作为第二入口：若内核已认领该请求（如携带有效 dsh-auth-* Cookie），
    // 或来源栅栏判定 403（交给内核返回 403 forbidden），直接放行。
    const connection = getConnection()
    if (connection && typeof connection.admit === 'function') {
      const admission = connection.admit({
        headers: req.headers,
        method: req.method,
        url: req.url || '/',
        socket: req.socket,
      })
      if (admission) {
        if ('peer' in admission && admission.peer && !(admission.peer.signal && admission.peer.signal.aborted)) {
          await next()
          return
        }
        if (admission.rejection === 403) {
          await next()
          return
        }
      }
    }
    const safeNext = sanitizeNextPath(req.url || '/')
    const location = safeNext === '/'
      ? PLUGIN_PREFIX + '/login'
      : PLUGIN_PREFIX + '/login?next=' + encodeURIComponent(safeNext)
    res.writeHead(302, {
      location,
      'cache-control': 'no-store',
    })
    res.end()
  }
}

// ---------------- 会话管理（H3：持久化到磁盘） ----------------

class PersistentSessions {
  constructor(filePath = sessionsPath()) {
    this._filePath = filePath
    this.live = new Map()
    this.ok = true
  }

  load() {
    let lines = []
    try {
      lines = readFileSync(this._filePath, 'utf8').split('\n').filter((l) => l.trim())
    } catch (e) { return }
    for (const line of lines) {
      let ev = null
      try { ev = JSON.parse(line) } catch (e) { continue }
      if (!ev || typeof ev.op !== 'string' || typeof ev.token !== 'string') continue
      if (ev.op === 'add' && ev.sess && typeof ev.sess === 'object') {
        const s = { username: String(ev.sess.username || ''), expiresAt: Number(ev.sess.expiresAt) || 0, browser: !!ev.sess.browser }
        if (s.expiresAt > Date.now()) this.live.set(ev.token, s)
      } else if (ev.op === 'remove') {
        this.live.delete(ev.token)
      } else if (ev.op === 'remove-many' && Array.isArray(ev.tokens)) {
        for (const t of ev.tokens) this.live.delete(t)
      } else if (ev.op === 'clear') {
        this.live.clear()
      }
    }
  }

  append(ev) {
    try {
      ensureDataDir()
      appendFileSync(this._filePath, JSON.stringify(ev) + '\n', { encoding: 'utf8', mode: 0o600 })
      this.ok = true
    } catch (e) {
      this.ok = false
    }
  }

  compact() {
    try {
      ensureDataDir()
      const out = []
      const now = Date.now()
      for (const [token, s] of this.live) {
        if (s.expiresAt > now) out.push({ op: 'add', token, sess: s })
      }
      writeFileSync(this._filePath, out.map((e) => JSON.stringify(e)).join('\n') + (out.length ? '\n' : ''), { encoding: 'utf8', mode: 0o600 })
    } catch (e) { /* 压缩失败不影响运行 */ }
  }

  get(token) { return this.live.get(token) }
  has(token) { return this.live.has(token) }
  delete(token) {
    this.live.delete(token)
    this.append({ op: 'remove', token })
  }
  set(token, sess) {
    this.live.set(token, sess)
    this.append({ op: 'add', token, sess })
  }
  deleteAllExcept(keepToken) {
    const removed = []
    for (const k of [...this.live.keys()]) {
      if (k !== keepToken) {
        this.live.delete(k)
        removed.push(k)
      }
    }
    if (removed.length > 0) this.append({ op: 'remove-many', tokens: removed })
  }
  clear() {
    this.live.clear()
    this.append({ op: 'clear', token: '*' })
  }
}

// ---------------- 登录页（含 H1 setup token 与 ?next= 透传） ----------------

const LOGIN_PAGE = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>DSH WebUI 认证</title>
<style>
  body {
    --dsw-alias-bg-base: rgb(255, 255, 255);
    --dsw-alias-bg-layer-1: rgb(255, 255, 255);
    --dsw-alias-bg-layer-2: rgb(255, 255, 255);
    --dsw-alias-border-l1: rgba(0, 0, 0, 0.04);
    --dsw-alias-border-l2: rgba(0, 0, 0, 0.1);
    --dsw-alias-label-primary: rgb(15, 17, 21);
    --dsw-alias-label-secondary: rgb(97, 102, 107);
    --dsw-alias-brand-primary: rgb(15, 17, 21);
    --dsw-alias-state-error-primary: rgb(236, 19, 19);
    --dsw-alias-state-success-primary: rgb(34, 197, 94);
    --dsw-alias-state-warn-primary: rgb(245, 158, 11);
  }
  body[data-ds-dark-theme] {
    --dsw-alias-bg-base: rgb(21, 21, 23);
    --dsw-alias-bg-layer-1: rgb(35, 35, 36);
    --dsw-alias-bg-layer-2: rgb(44, 44, 46);
    --dsw-alias-border-l1: rgba(255, 255, 255, 0.06);
    --dsw-alias-border-l2: rgba(255, 255, 255, 0.12);
    --dsw-alias-label-primary: rgb(249, 250, 251);
    --dsw-alias-label-secondary: rgb(207, 211, 214);
    --dsw-alias-brand-primary: rgb(249, 250, 251);
    --dsw-alias-state-error-primary: rgb(242, 90, 90);
    --dsw-alias-state-success-primary: rgb(34, 197, 94);
    --dsw-alias-state-warn-primary: rgb(245, 158, 11);
  }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: var(--dsw-alias-bg-base, #f7f7f8); font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
  .card { width: 340px; max-width: calc(100vw - 48px); padding: 28px 24px; box-sizing: border-box;
    background: var(--dsw-alias-bg-layer-1, #fff); border: 1px solid var(--dsw-alias-border-l1, #ddd);
    border-radius: 8px; box-shadow: 0 12px 32px rgba(0,0,0,.08); }
  h1 { margin: 0 0 4px; font-size: 18px; color: var(--dsw-alias-label-primary, #222); }
  .sub { margin: 0 0 6px; font-size: 13px; line-height: 1.6; color: var(--dsw-alias-label-secondary, #888); }
  label { display: block; font-size: 12px; color: var(--dsw-alias-label-secondary, #888); margin: 12px 0 5px; }
  input { box-sizing: border-box; width: 100%; padding: 7px 9px; font-size: 13px; color: var(--dsw-alias-label-primary, #222);
    background: var(--dsw-alias-bg-layer-2, #fff); border: 1px solid var(--dsw-alias-border-l1, #ccc); border-radius: 4px; outline: none; }
  input:focus { border-color: var(--dsw-alias-brand-primary, #4a7cf7); }
  input:-webkit-autofill, input:-webkit-autofill:hover, input:-webkit-autofill:focus {
    -webkit-text-fill-color: var(--dsw-alias-label-primary, #222);
    -webkit-box-shadow: 0 0 0 1000px var(--dsw-alias-bg-layer-2, #fff) inset;
    box-shadow: 0 0 0 1000px var(--dsw-alias-bg-layer-2, #fff) inset;
    caret-color: var(--dsw-alias-label-primary, #222);
    transition: background-color 999999s ease-in-out 0s;
  }
  button { width: 100%; margin-top: 18px; padding: 8px 18px; font-size: 13px; cursor: pointer;
    color: var(--dsw-alias-label-primary, #222); background: var(--dsw-alias-bg-layer-1, #fff);
    border: 1px solid var(--dsw-alias-border-l2, #999); border-radius: 4px; }
  button:disabled { opacity: .55; cursor: default; }
  .err { display: none; margin: 10px 0 0; font-size: 12px; color: var(--dsw-alias-state-error-primary, #d1242f); }
  .hint { margin: 14px 0 0; font-size: 12px; line-height: 1.6; color: var(--dsw-alias-label-secondary, #888);
    border-top: 1px solid var(--dsw-alias-border-l1, #e5e5e5); padding-top: 10px; }
  .token-row { display: none; }
</style>
</head>
<body>
<script>
(function () {
  var preference = "__THEME_PREFERENCE__";
  if (preference !== 'light' && preference !== 'dark') preference = 'system';
  var mq = typeof matchMedia !== 'undefined' ? matchMedia('(prefers-color-scheme: dark)') : null;
  function apply() {
    var systemDark = preference === 'system' && !!mq && mq.matches;
    var dark = preference === 'dark' || systemDark;
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
    document.body.toggleAttribute('data-ds-dark-theme', dark);
  }
  apply();
  if (preference === 'system' && mq) {
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', apply);
    else if (typeof mq.addListener === 'function') mq.addListener(apply);
  }
})();
</script>
<div class="card">
  <h1>DSH WebUI</h1>
  <p class="sub" id="sub"></p>
  <form id="f">
    <div class="token-row" id="tokenrow">
      <label for="t">初始化令牌（见 dsh 日志或数据目录的 setup-token 文件）</label>
      <input id="t" type="password" autocomplete="off" spellcheck="false">
    </div>
    <label for="u">用户名</label>
    <input id="u" type="text" autocomplete="username" autofocus spellcheck="false">
    <label for="p" id="pl">密码</label>
    <input id="p" type="password" autocomplete="current-password">
    <div id="pc" style="display:none">
      <label for="p2">确认密码</label>
      <input id="p2" type="password" autocomplete="new-password">
    </div>
    <button id="b" type="submit">登录</button>
    <p class="err" id="e"></p>
  </form>
  <p class="hint">忘记密码：删除插件数据目录的 dsh-webui-auth.json 文件即可重置。</p>
</div>
<script>
var MODE = "__MODE__";
var sub = document.getElementById('sub'), pl = document.getElementById('pl'), pc = document.getElementById('pc'), e = document.getElementById('e'),
  u = document.getElementById('u'), p = document.getElementById('p'), p2 = document.getElementById('p2'), b = document.getElementById('b'),
  f = document.getElementById('f'), t = document.getElementById('t'), tokenrow = document.getElementById('tokenrow');
function show(msg) { e.textContent = msg; e.style.display = 'block'; }
if (MODE === 'setup') {
  sub.textContent = '首次使用：输入初始化令牌并创建管理员账号密码，之后访问 WebUI 需要登录。';
  tokenrow.style.display = 'block';
  pl.textContent = '密码（至少 8 位，含大小写、数字、特殊符号）';
  pc.style.display = 'block';
  b.textContent = '创建账号';
} else {
  sub.textContent = '此界面已启用身份认证，请登录后继续使用。';
}
function validUsername(name) { return /^[A-Za-z0-9_-]{3,32}$/.test(name); }
function readNextParam() {
  try {
    var next = new URLSearchParams(location.search).get('next');
    if (typeof next === 'string' && next.charAt(0) === '/' && next.charAt(1) !== '/') return next;
  } catch (err) { /* ignore */ }
  return '/';
}
function goTo(target) {
  var url = (typeof target === 'string' && target.charAt(0) === '/' && target.charAt(1) !== '/') ? target : '/';
  location.href = url;
}
f.addEventListener('submit', function (ev) {
  ev.preventDefault();
  var username = u.value.trim(), password = p.value, token = t ? t.value.trim() : '';
  if (MODE === 'setup') {
    if (!token) return show('请输入初始化令牌（dsh 启动日志中查找 [dsh-webui-auth] setup token）');
    if (!validUsername(username)) return show('用户名需为 3-32 位字母、数字、下划线或连字符');
    if (password.length < 8) return show('密码至少需要 8 位');
    if (!/[a-z]/.test(password)) return show('密码必须包含小写字母');
    if (!/[A-Z]/.test(password)) return show('密码必须包含大写字母');
    if (!/[0-9]/.test(password)) return show('密码必须包含数字');
    if (!/[!@#$%^&*()_+\\-=\\[\\]{}|;:,.<>?/~]/.test(password)) return show('密码必须包含特殊符号');
    if (password !== p2.value) return show('两次输入的密码不一致');
  }
  b.disabled = true; b.textContent = '请稍候…';
  var body = { username: username, password: password, next: readNextParam() };
  if (MODE === 'setup') body.token = token;
  fetch(MODE === 'setup' ? '/dsh-webui-auth/setup' : '/dsh-webui-auth/login', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
  }).then(function (r) { return r.json(); }).then(function (r) {
    if (r && r.ok) { goTo(r.redirect); return; }
    b.disabled = false; b.textContent = MODE === 'setup' ? '创建账号' : '登录';
    if (r && r.error === 'rate-limited') show('尝试次数过多，请一分钟后重试');
    else if (r && r.error === 'setup-token-required') show('初始化令牌缺失或不正确（见 dsh 启动日志）');
    else if (r && r.error === 'weak-password') show('密码强度不足：至少 8 位，需包含大小写字母、数字和特殊符号');
    else if (r && r.error === 'username-invalid') show('用户名需为 3-32 位字母、数字、下划线或连字符');
    else if (r && r.error === 'not-configured') show('凭据尚未配置，请刷新页面后重新创建');
    else if (r && r.error === 'already-configured') show('认证已启用，请使用登录模式');
    else if (r && r.error === 'unsupported-core') show('当前 DSH 版本过低，dsh-webui-auth 0.4.0 需要 DSH >= 0.3.0-rc.1');
    else show(MODE === 'setup' ? '创建失败，请检查输入' : '用户名或密码错误');
  }).catch(function () {
    b.disabled = false; b.textContent = MODE === 'setup' ? '创建账号' : '登录';
    show('无法连接认证服务，请刷新重试');
  });
});
</script>
</body>
</html>`

// ---------------- DSH 外观偏好 ----------------

const THEME_NAMESPACE = 'ui-theme'
const THEME_PREFERENCE_DEFAULT = 'system'

function themePreference(ctx) {
  try {
    const settings = ctx.get('settings')
    if (settings === undefined) return THEME_PREFERENCE_DEFAULT
    const section = settings.get(THEME_NAMESPACE)
    if (section === undefined) return THEME_PREFERENCE_DEFAULT
    const preference = section.preference
    return (preference === 'light' || preference === 'dark') ? preference : THEME_PREFERENCE_DEFAULT
  } catch (e) {
    return THEME_PREFERENCE_DEFAULT
  }
}

// 供测试与工具脚本使用（Cordis 加载时只消费 name/inject/apply，多余导出无副作用）
export {
  hashPassword, verifyPassword, auditLog, readAuditEntries, resolveDataDirFrom, DATA_DIR,
  COOKIE_NAME, PersistentSessions,
  readHeader, readCookieValue, sessionCookie, clearSessionCookie,
  coreAuthCookieName, clearCoreAuthCookieIfPresent,
  isPluginPath, hasTokenQuery, isNavigationRequest, sanitizeNextPath,
  createAuthProvider, createNavigationGate,
}

// ---------------- 插件主体 ----------------

export async function apply(ctx) {
  // H1: 每次启动生成随机 setup token，仅打印到宿主日志（并 0600 落盘）。
  const SETUP_TOKEN = randomBytes(16).toString('hex')

  let enabledFlag = false
  let explicitlyDisabled = false
  async function refreshState() {
    const creds = await readCredentials(ctx)
    enabledFlag = isEnabled(creds)
    explicitlyDisabled = isExplicitlyDisabled(creds)
  }
  await refreshState()

  // H3: 持久化会话（启动重放 + 压缩）
  const sessions = new PersistentSessions()
  sessions.load()
  sessions.compact()

  // H4: 按 IP 限流 { ip -> [timestamps] }
  const failuresByIp = new Map()
  const RATE_WINDOW_MS = 60_000
  const RATE_MAX = 5

  function ipRateLimited(ip) {
    if (!ip) return false
    const now = Date.now()
    const arr = (failuresByIp.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS)
    if (arr.length >= RATE_MAX) {
      failuresByIp.set(ip, arr)
      return true
    }
    return false
  }
  function recordFailure(ip) {
    if (!ip) return
    const now = Date.now()
    const arr = (failuresByIp.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS)
    arr.push(now)
    failuresByIp.set(ip, arr)
  }

  function isSecureListener() {
    try {
      return ctx.get('webServer')?.protocol === 'https:'
    } catch (e) {
      return false
    }
  }

  // 会话 → Peer 管理器（随 connection.authentication 服务生命周期启停）
  let providerActive = false
  /** @type {SessionPeerManager | null} */
  let activePeers = null
  let activeConnection = null

  function checkPluginSession(req) {
    if (!enabledFlag) return false
    const token = readCookieValue(req, COOKIE_NAME)
    if (!token) return false
    const s = sessions.get(token)
    if (!s) return false
    if (s.expiresAt <= Date.now()) {
      sessions.delete(token)
      if (activePeers) void activePeers.revoke(token)
      return false
    }
    if (s.browser === true) s.expiresAt = Date.now() + SESSION_BROWSER_TTL_MS
    return true
  }

  function createSession(username, ttl) {
    const token = randomBytes(24).toString('hex')
    const ttlMs = ttl > 0 ? ttl * 3600 * 1000 : SESSION_BROWSER_TTL_MS
    sessions.set(token, { username, expiresAt: Date.now() + ttlMs, browser: ttl <= 0 })
    if (activePeers) activePeers.getOrCreate(token)
    return { token, maxAge: ttl > 0 ? ttl * 3600 : undefined }
  }

  async function destroySessionToken(token) {
    if (!token) return
    sessions.delete(token)
    if (activePeers) await activePeers.revoke(token)
  }

  async function destroyAllSessionsExcept(keepToken) {
    sessions.deleteAllExcept(keepToken)
    if (activePeers) await activePeers.revokeAllExcept(keepToken)
  }

  async function destroyAllSessions() {
    sessions.clear()
    if (activePeers) await activePeers.revokeAll()
  }

  // 1. 注册认证 Provider（DSH >= 0.3.0-rc.1 公开扩展点）
  const authProvider = createAuthProvider({
    isEnabled: () => enabledFlag,
    sessions,
    getPeers: () => activePeers,
  })

  if (typeof ctx.inject === 'function') {
    ctx.inject(['connection', 'connection.authentication'], (authCtx) => {
      const connection = authCtx.connection
      const auth = authCtx['connection.authentication']
      if (!connection || typeof connection.createPeer !== 'function' || !auth || typeof auth.register !== 'function') {
        authCtx.logger.error('[dsh-webui-auth] unsupported core: connection.authentication or connection.createPeer missing (requires DSH >= 0.3.0-rc.1)')
        return
      }
      const peerManager = new SessionPeerManager({
        createPeer: () => connection.createPeer({ principal: { kind: 'owner' }, interactions: 'answer' }),
        logger: authCtx.logger,
      })
      activePeers = peerManager
      activeConnection = connection
      providerActive = true

      auth.register(authProvider)

      // 跟踪本插件 Peer 建立的 WebSocket upgrade socket，确保登出/改密立刻断线
      authCtx.on('webserver/upgrade', async (_req, socket, _head, peer, next) => {
        if (peer && peerManager.trackUpgrade(peer, socket) && socket.destroyed) {
          return
        }
        await next()
      })

      authCtx.effect(() => async () => {
        providerActive = false
        if (activePeers === peerManager) activePeers = null
        if (activeConnection === connection) activeConnection = null
        await peerManager.dispose()
      }, 'dsh-webui-auth: session peers')

      authCtx.logger.info('[dsh-webui-auth] authentication provider active (coexists with core Token auth)')
    })
  }

  // 旧内核诊断（<=0.2.x 没有 connection.authentication）：启动就绪后仍未激活则明确报错，绝不静默降级
  const warnIfUnsupported = () => {
    if (!providerActive) {
      ctx.logger.error('[dsh-webui-auth] unsupported core: connection.authentication unavailable (requires DSH >= 0.3.0-rc.1); authentication provider and navigation gate are inactive')
    }
  }
  if (typeof ctx.on === 'function') {
    ctx.on('ready', warnIfUnsupported)
  }
  if (ctx.get('connection') && !ctx.get('connection.authentication')) {
    warnIfUnsupported()
  }

  // 2. 导航闸门中间件（替代 0.3.7 的 prefix '' 兜底占位）
  const navigationGate = createNavigationGate({
    isActive: () => providerActive,
    isDisabled: () => explicitlyDisabled,
    hasValidPluginSession: checkPluginSession,
    getConnection: () => activeConnection || ctx.get('connection'),
  })
  ctx.on('webserver/request', navigationGate)

  // 3. 入口 URL 公告（open: false，不抢占内核自动打开浏览器）
  ctx.on('webserver/entry-url', (baseUrl, entries) => {
    if (!providerActive || !Array.isArray(entries)) return
    const base = String(baseUrl || '').replace(/\/+$/, '')
    entries.push({ label: 'dsh-webui-auth', url: base + PLUGIN_PREFIX + '/login', open: false })
  })

  ctx.logger.info('[dsh-webui-auth] started, credentials file: ' + configPath())
  if (!enabledFlag && !explicitlyDisabled) {
    try {
      ensureDataDir()
      writeFileSync(DATA_DIR + '/setup-token', SETUP_TOKEN + '\n', { mode: 0o600 })
    } catch (e) { /* 落盘失败时仍可从日志读取 */ }
    ctx.logger.info('[dsh-webui-auth] setup token (first-run administrator creation): ' + SETUP_TOKEN)
  }

  // 后台任务：过期会话与 Peer 清理 + enabled 状态刷新
  const bgTimer = setInterval(async () => {
    const now = Date.now()
    for (const [k, s] of [...sessions.live]) {
      if (s.expiresAt <= now) {
        sessions.delete(k)
        if (activePeers) void activePeers.revoke(k)
      }
    }
    try {
      await refreshState()
    } catch (e) { /* keep last state */ }
  }, 60000)
  if (typeof bgTimer.unref === 'function') bgTimer.unref()
  ctx.effect(() => () => clearInterval(bgTimer), 'dsh-webui-auth: background timer')

  // ---------------- 端点（全部显式声明 auth 策略） ----------------

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/login',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method === 'GET' || req.method === 'HEAD') {
          const page = LOGIN_PAGE
            .replace('__MODE__', enabledFlag ? 'login' : 'setup')
            .replace('__THEME_PREFERENCE__', themePreference(ctx))
          res.writeHead(200, {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'DENY',
            'referrer-policy': 'no-referrer',
            'x-robots-tag': 'noindex, nofollow',
            'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
          })
          res.end(req.method === 'HEAD' ? undefined : page)
          return
        }
        if (req.method === 'POST') {
          const body = await readJsonBody(req, res)
          if (body === null) return
          if (!providerActive) {
            sendJson(res, 503, { ok: false, error: 'unsupported-core' })
            return
          }
          if (!enabledFlag) {
            sendJson(res, 200, { ok: false, error: 'not-configured' })
            return
          }
          const username = String(body.username || '').trim()
          const password = String(body.password || '')
          const creds = await readCredentials(ctx)
          if (!isEnabled(creds)) {
            sendJson(res, 200, { ok: false, error: 'not-configured' })
            return
          }
          const meta = requestMeta(req)
          if (ipRateLimited(meta.ip)) {
            await auditLog(ctx, 'login_rate_limited', { username: username || null, ip: meta.ip, ua: meta.ua })
            sendJson(res, 429, { ok: false, error: 'rate-limited' })
            return
          }
          let valid = false
          if (username === creds.username && typeof creds.hash === 'string') {
            valid = await verifyPassword(password, creds.hash)
          } else {
            valid = await dummyVerify(password)
          }
          if (!valid) {
            recordFailure(meta.ip)
            await auditLog(ctx, 'login_failure', { username: username || null, ip: meta.ip, ua: meta.ua })
            sendJson(res, 200, { ok: false, error: 'invalid' })
            return
          }
          const sessionTtl = ttlOf(creds)
          const s = createSession(username, sessionTtl)
          const secure = isSecureListener()
          setResponseCookies(res, sessionCookie(s.token, s.maxAge, secure), clearCoreAuthCookieIfPresent(req, secure))
          await auditLog(ctx, 'login_success', { username, ip: meta.ip, ua: meta.ua })
          sendJson(res, 200, { ok: true, redirect: sanitizeNextPath(body.next) })
          return
        }
        sendJson(res, 405, { error: '仅支持 GET/POST' })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: login page')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/setup',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (!providerActive) {
          sendJson(res, 503, { ok: false, error: 'unsupported-core' })
          return
        }
        if (enabledFlag) {
          const meta = requestMeta(req)
          await auditLog(ctx, 'setup_failure', { username: null, ip: meta.ip, ua: meta.ua, detail: '已初始化，拒绝重复配置' })
          sendJson(res, 200, { ok: false, error: 'already-configured' })
          return
        }
        // H1: 首次配置必须携带本次启动的 setup token
        const body = await readJsonBody(req, res)
        if (body === null) return
        const suppliedToken = typeof body.token === 'string' ? body.token.trim() : ''
        const meta = requestMeta(req)
        if (!safeTokenEquals(suppliedToken, SETUP_TOKEN)) {
          await auditLog(ctx, 'setup_failure', { username: null, ip: meta.ip, ua: meta.ua, detail: 'setup token 缺失或不匹配' })
          sendJson(res, 200, { ok: false, error: 'setup-token-required' })
          return
        }
        const username = String(body.username || '').trim()
        const password = String(body.password || '')
        const nameErr = usernameError(username)
        if (nameErr) {
          await auditLog(ctx, 'setup_failure', { username: username || null, ip: meta.ip, ua: meta.ua, detail: '用户名格式不合法' })
          sendJson(res, 200, { ok: false, error: 'username-invalid' })
          return
        }
        const st = passwordStrength(password)
        if (!st.ok) {
          await auditLog(ctx, 'setup_failure', { username, ip: meta.ip, ua: meta.ua, detail: '密码强度不足' })
          sendJson(res, 200, { ok: false, error: 'weak-password', reason: st.reason })
          return
        }
        await writeCredentials(ctx, { v: 3, username, hash: await hashPassword(password), ttl: TTL_DEFAULT })
        try { unlinkSync(DATA_DIR + '/setup-token') } catch (e) { /* already gone */ }
        enabledFlag = true
        explicitlyDisabled = false
        const s = createSession(username, TTL_DEFAULT)
        const secure = isSecureListener()
        setResponseCookies(res, sessionCookie(s.token, s.maxAge, secure), clearCoreAuthCookieIfPresent(req, secure))
        await auditLog(ctx, 'setup_success', { username, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true, redirect: sanitizeNextPath(body.next) })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: setup')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/logout',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const cookieToken = readCookieValue(req, COOKIE_NAME)
        const cookieSession = cookieToken ? sessions.get(cookieToken) : null
        await destroySessionToken(cookieToken)
        const secure = isSecureListener()
        setResponseCookies(res, clearSessionCookie(secure), clearCoreAuthCookieIfPresent(req, secure))
        const meta = requestMeta(req)
        await auditLog(ctx, 'logout', { username: cookieSession ? cookieSession.username : null, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: logout')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/status',
    auth: 'required',
    handler: async (req, res, peer) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        const creds = await readCredentials(ctx)
        const enabled = isEnabled(creds)
        const sessionToken = readCookieValue(req, COOKIE_NAME)
        const hasSession = (sessionToken !== null && sessions.get(sessionToken) !== undefined)
          || Boolean(activePeers && peer && activePeers.owns(peer))
        sendJson(res, 200, {
          enabled,
          disabled: isExplicitlyDisabled(creds),
          username: enabled ? creds.username : null,
          ttl: ttlOf(creds),
          carrier: hasSession ? 'session' : 'token',
          sessionsPersisted: sessions.ok,
          supported: providerActive,
        })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: status')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/audit',
    auth: 'required',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        let limit = 10
        if (typeof req.url === 'string') {
          const m = /[?&]limit=(\d+)/.exec(req.url)
          if (m) limit = Math.min(Math.max(Number(m[1]), 1), 100)
        }
        const entries = await readAuditEntries(ctx, limit)
        sendJson(res, 200, { ok: true, entries })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: audit')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/configure',
    auth: 'required',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const username = String(body.username || '').trim()
        const password = String(body.password || '')
        const current = String(body.current || '')
        const creds = await readCredentials(ctx)
        const meta = requestMeta(req)
        const nameErr = usernameError(username)
        if (nameErr) {
          await auditLog(ctx, 'configure_failure', { username: username || null, ip: meta.ip, ua: meta.ua, detail: '用户名格式不合法' })
          sendJson(res, 200, { ok: false, error: 'username-invalid' })
          return
        }
        const wasEnabled = isEnabled(creds)
        const hashIsScrypt = creds !== null && typeof creds.hash === 'string' && creds.hash.startsWith(SCRYPT_PREFIX)
        const keepPassword = wasEnabled && !password && hashIsScrypt
        if (wasEnabled && !password && !hashIsScrypt) {
          await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '旧版哈希不支持保留，必须设置新密码' })
          sendJson(res, 200, { ok: false, error: 'legacy-hash' })
          return
        }
        if (!keepPassword) {
          const st = passwordStrength(password)
          if (!st.ok) {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '密码强度不足' })
            sendJson(res, 200, { ok: false, error: 'weak-password', reason: st.reason })
            return
          }
        }
        if (wasEnabled) {
          const curValid = current && typeof creds.hash === 'string' && await verifyPassword(current, creds.hash)
          if (!curValid) {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '当前密码不正确' })
            sendJson(res, 200, { ok: false, error: 'current-invalid' })
            return
          }
        }
        if (!wasEnabled && !providerActive) {
          await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '内核不支持 connection.authentication，拒绝启用' })
          sendJson(res, 503, { ok: false, error: 'unsupported-core' })
          return
        }
        let ttl = wasEnabled ? ttlOf(creds) : TTL_DEFAULT
        if (body.ttl !== undefined) {
          ttl = Number(body.ttl)
          if (!Number.isInteger(ttl) || !TTL_OPTIONS.includes(ttl)) {
            sendJson(res, 200, { ok: false, error: 'ttl-invalid' })
            return
          }
        }
        const credsOut = (keepPassword && typeof creds.hash === 'string')
          ? { v: 3, username, hash: creds.hash, ttl }
          : { v: 3, username, hash: await hashPassword(password), ttl }
        await writeCredentials(ctx, credsOut)
        try { unlinkSync(DATA_DIR + '/setup-token') } catch (e) { /* already gone */ }
        enabledFlag = true
        explicitlyDisabled = false
        if (wasEnabled) {
          const keepToken = readCookieValue(req, COOKIE_NAME)
          const secure = isSecureListener()
          if (keepToken && sessions.has(keepToken)) {
            await destroyAllSessionsExcept(keepToken)
            // 同步刷新当前会话的有效期并重发 Cookie（例如从 12h 改为「浏览器会话」ttl=0 时，
            // 必须重新下发不带 Max-Age 的 Set-Cookie，把浏览器里的持久 Cookie 降级为会话 Cookie）。
            const ttlMs = ttl > 0 ? ttl * 3600 * 1000 : SESSION_BROWSER_TTL_MS
            sessions.set(keepToken, { username, expiresAt: Date.now() + ttlMs, browser: ttl <= 0 })
            setResponseCookies(
              res,
              sessionCookie(keepToken, ttl > 0 ? ttl * 3600 : undefined, secure),
              clearCoreAuthCookieIfPresent(req, secure),
            )
          } else {
            await destroyAllSessions()
            const s = createSession(username, ttl)
            setResponseCookies(res, sessionCookie(s.token, s.maxAge, secure), clearCoreAuthCookieIfPresent(req, secure))
          }
        } else {
          const s = createSession(username, ttl)
          const secure = isSecureListener()
          setResponseCookies(res, sessionCookie(s.token, s.maxAge, secure), clearCoreAuthCookieIfPresent(req, secure))
        }
        const detailParts = []
        if (!keepPassword) detailParts.push('密码已修改')
        if (body.ttl !== undefined) detailParts.push('有效期已修改')
        await auditLog(ctx, 'configure_success', { username, ip: meta.ip, ua: meta.ua, detail: detailParts.length ? detailParts.join('，') : null })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: configure')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-auth/disable',
    auth: 'required',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const current = String(body.current || '')
        const creds = await readCredentials(ctx)
        const meta = requestMeta(req)
        if (!isEnabled(creds)) {
          sendJson(res, 200, { ok: true })
          return
        }
        const curValid = current && typeof creds.hash === 'string' && await verifyPassword(current, creds.hash)
        if (!curValid) {
          await auditLog(ctx, 'disable_failure', { username: creds.username, ip: meta.ip, ua: meta.ua, detail: '当前密码不正确' })
          sendJson(res, 200, { ok: false, error: 'current-invalid' })
          return
        }
        await writeCredentials(ctx, { v: 1, enabled: false })
        await destroyAllSessions()
        res.setHeader('Set-Cookie', clearSessionCookie(isSecureListener()))
        enabledFlag = false
        explicitlyDisabled = true
        await auditLog(ctx, 'disable_success', { username: creds.username, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-auth: disable')
}

// ---------------- CLI：node index.js audit [--limit N] ----------------

let metaFilePath = null
try {
  let u = import.meta.url
  const q = u.indexOf('?')
  if (q !== -1) u = u.slice(0, q)
  const h = u.indexOf('#')
  if (h !== -1) u = u.slice(0, h)
  metaFilePath = fileURLToPath(u)
} catch (e) { /* not a file URL */ }

const isCliEntry = metaFilePath !== null && (() => {
  try {
    const entry = process.argv[1]
    if (!entry) return false
    const self = process.platform === 'win32' ? metaFilePath.toLowerCase() : metaFilePath
    const resolved = resolvePath(entry)
    return (process.platform === 'win32' ? resolved.toLowerCase() : resolved) === self
  } catch (e) {
    return false
  }
})()

if (isCliEntry) {
  const cmd = process.argv[2]
  if (cmd === 'audit') {
    const li = process.argv.indexOf('--limit')
    let limit = 20
    if (li >= 0 && process.argv[li + 1] !== undefined) {
      const n = Number(process.argv[li + 1])
      if (Number.isFinite(n) && n > 0) limit = Math.min(Math.floor(n), 200)
    }
    const file = auditFileForCli()
    const rows = []
    if (file) {
      try {
        const lines = readFileSync(file, 'utf8').split('\n').filter((l) => l.trim())
        for (let i = lines.length - 1; i >= 0 && rows.length < limit; i--) {
          try { rows.push(JSON.parse(lines[i])) } catch (e) { /* skip malformed */ }
        }
      } catch (e) { /* 文件尚不存在 */ }
    }
    console.log('[dsh-webui-auth] 审计日志：最近 ' + rows.length + ' 条' + (file ? '（文件: ' + file + '）' : ''))
    if (rows.length === 0) {
      console.log('（暂无审计记录；登录/配置等安全事件会追加写入插件目录的 audit.jsonl）')
    }
    for (const r of rows) {
      const parts = [r.ts || '?', r.event || '?']
      if (r.username) parts.push('user=' + r.username)
      if (r.ip) parts.push('ip=' + r.ip)
      if (r.detail) parts.push('detail=' + String(r.detail))
      console.log('  ' + parts.join('  '))
    }
  } else {
    console.log('[dsh-webui-auth] 用法: node index.js audit [--limit N]')
  }
  process.exit(0)
}
