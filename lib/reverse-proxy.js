/**
 * Zero-dependency Reverse Proxy Gateway for dsh-webui-auth.
 *
 * Opens a dedicated HTTP + WebSocket ingress port on demand that forwards
 * validated reverse-proxied traffic to DSH's loopback webServer while enforcing
 * defense-in-depth security controls:
 *
 *   1. Fail-closed TCP peer IP allowlist (`socket.remoteAddress`):
 *      Only loopback (127.0.0.1 / ::1) and explicitly allowlisted proxy
 *      IPs/CIDRs may establish a TCP connection. All others are destroyed
 *      immediately at socket accept with zero bytes written.
 *   2. Optional (default ON) 256-bit shared proxy secret (`X-DSH-Proxy-Secret`),
 *      compared via HMAC-normalized timingSafeEqual and stripped before
 *      forwarding upstream.
 *   3. Strict HTTP `Host` / `X-Forwarded-Host` allowlist (exact domains/hosts,
 *      no wildcards; loopback Host only accepted from loopback TCP peers).
 *   4. Optional (default ON) HTTPS origin enforcement (`X-Forwarded-Proto: https`)
 *      with automatic `; Secure` attribute hardening on upstream `Set-Cookie`.
 *   5. Strict `Origin` & `Sec-Fetch-Site` anti-CSRF / anti-CSWSH fence before
 *      rewriting `Host` / `Origin` to DSH's loopback authority.
 *   6. Unspoofable client IP extraction (rightmost untrusted IP in XFF) and
 *      per-boot internal hop token so DSH endpoints can distinguish direct
 *      localhost management from remote proxied sessions.
 *   7. Full socket & upgraded WebSocket tracking for instant kill-switch stop
 *      and live revocation when allowlist entries are removed.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { Agent as HttpAgent, request as httpRequest, createServer as createHttpServer } from 'node:http'
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https'
import { isIP } from 'node:net'
import { networkInterfaces } from 'node:os'

export const PROXY_SECRET_HEADER = 'x-dsh-proxy-secret'
export const GATEWAY_HOP_HEADER = 'x-dsh-wua-gw-hop'
export const GATEWAY_PROTO_HEADER = 'x-dsh-wua-gw-proto'
export const GATEWAY_CLIENT_IP_HEADER = 'x-dsh-wua-client-ip'

const MAX_ALLOWED_DOMAINS = 32
const MAX_ALLOWED_PROXY_IPS = 64
const IPV4_MIN_CIDR = 8
const IPV6_MIN_CIDR = 32

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

const STRIP_INCOMING_HEADERS = new Set([
  PROXY_SECRET_HEADER,
  GATEWAY_HOP_HEADER,
  GATEWAY_PROTO_HEADER,
  GATEWAY_CLIENT_IP_HEADER,
  'cf-connecting-ip',
  'true-client-ip',
  'x-real-ip',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'forwarded',
])

// ---------------- IPv4 / IPv6 & CIDR 工具 ----------------

function stripZoneId(ip) {
  const idx = ip.indexOf('%')
  return idx === -1 ? ip : ip.slice(0, idx)
}

function ipv4ToBigInt(ip) {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let out = 0n
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null
    if (p.length > 1 && p.startsWith('0')) return null
    const n = Number(p)
    if (!Number.isInteger(n) || n < 0 || n > 255) return null
    out = (out << 8n) | BigInt(n)
  }
  return out
}

function bigIntToIpv4(val) {
  return [
    Number((val >> 24n) & 0xffn),
    Number((val >> 16n) & 0xffn),
    Number((val >> 8n) & 0xffn),
    Number(val & 0xffn),
  ].join('.')
}

function ipv6ToBigInt(raw) {
  const ip = stripZoneId(raw).toLowerCase()
  if (!ip) return null

  const dbl = ip.split('::')
  if (dbl.length > 2) return null

  const expandPart = (part) => {
    if (!part) return []
    const segs = part.split(':')
    const out = []
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]
      if (s.includes('.')) {
        if (i !== segs.length - 1) return null
        const v4 = ipv4ToBigInt(s)
        if (v4 === null) return null
        out.push(Number((v4 >> 16n) & 0xffffn))
        out.push(Number(v4 & 0xffffn))
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(s)) return null
        out.push(parseInt(s, 16))
      }
    }
    return out
  }

  let groups = null
  if (dbl.length === 2) {
    const left = expandPart(dbl[0])
    const right = expandPart(dbl[1])
    if (left === null || right === null) return null
    const missing = 8 - (left.length + right.length)
    if (missing < 1) return null
    groups = [...left, ...new Array(missing).fill(0), ...right]
  } else {
    const all = expandPart(ip)
    if (all === null || all.length !== 8) return null
    groups = all
  }

  let out = 0n
  for (const g of groups) {
    out = (out << 16n) | BigInt(g)
  }
  return out
}

/**
 * 规范化 IP 地址：
 * - 去除 IPv6 zone id 与首尾空白；
 * - 将 IPv4-mapped IPv6（如 ::ffff:192.168.1.2 或 ::ffff:c0a8:0102）折叠为标准 IPv4；
 * - 不可解析时返回 null。
 */
export function normalizeIp(raw) {
  if (typeof raw !== 'string') return null
  let s = raw.trim()
  if (!s) return null
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1)
  s = stripZoneId(s)
  const ver = isIP(s)
  if (ver === 4) {
    const v4 = ipv4ToBigInt(s)
    return v4 === null ? null : bigIntToIpv4(v4)
  }
  if (ver === 6) {
    const v6 = ipv6ToBigInt(s)
    if (v6 === null) return null
    // ::ffff:0:0/96 -> IPv4
    if ((v6 >> 32n) === 0xffffn) {
      return bigIntToIpv4(v6 & 0xffffffffn)
    }
    return s.toLowerCase()
  }
  return null
}

function parseNormalizedIp(raw) {
  const norm = normalizeIp(raw)
  if (!norm) return null
  const ver = isIP(norm)
  if (ver === 4) {
    const val = ipv4ToBigInt(norm)
    return val === null ? null : { family: 4, value: val, normalized: norm }
  }
  if (ver === 6) {
    const val = ipv6ToBigInt(norm)
    return val === null ? null : { family: 6, value: val, normalized: norm }
  }
  return null
}

/**
 * 解析并校验允许列表中的单个 IP 或 CIDR 条目。
 * 拒绝通配符（0.0.0.0、::、/0）以及过宽网段（IPv4 < /8、IPv6 < /32）。
 */
export function parseProxyIpRule(raw) {
  if (typeof raw !== 'string') return { ok: false, error: 'IP 规则必须为字符串' }
  const trimmed = raw.trim()
  if (!trimmed) return { ok: false, error: 'IP 规则不能为空' }
  const slashIdx = trimmed.indexOf('/')
  const ipPart = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx).trim()
  const prefixPart = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1).trim()

  const parsed = parseNormalizedIp(ipPart)
  if (!parsed) {
    return { ok: false, error: `无效的 IP 地址：${trimmed}` }
  }

  // 禁止全零未指定地址（如 0.0.0.0 或 ::）
  if (parsed.value === 0n) {
    return { ok: false, error: `安全限制：不允许将未指定地址 ${trimmed} 加入白名单` }
  }

  const bits = parsed.family === 4 ? 32 : 128
  let prefix = bits
  if (prefixPart !== null) {
    if (!/^\d{1,3}$/.test(prefixPart)) {
      return { ok: false, error: `无效的 CIDR 前缀：${trimmed}` }
    }
    prefix = Number(prefixPart)
    const minPrefix = parsed.family === 4 ? IPV4_MIN_CIDR : IPV6_MIN_CIDR
    if (!Number.isInteger(prefix) || prefix < minPrefix || prefix > bits) {
      return {
        ok: false,
        error: `安全限制：${parsed.family === 4 ? 'IPv4' : 'IPv6'} CIDR 前缀长度须在 /${minPrefix} 到 /${bits} 之间（拒绝过宽网段：${trimmed}）`,
      }
    }
  }

  const hostBits = BigInt(bits - prefix)
  const mask = prefix === 0 ? 0n : (((1n << BigInt(bits)) - 1n) ^ ((1n << hostBits) - 1n))
  const network = parsed.value & mask
  const canonical = prefix === bits ? parsed.normalized : `${parsed.normalized}/${prefix}`

  return {
    ok: true,
    rule: {
      family: parsed.family,
      network,
      mask,
      prefix,
      canonical,
      isPrivate: isPrivateParsedIp(parsed.family, network),
    },
  }
}

export function isLoopbackIp(raw) {
  const parsed = parseNormalizedIp(raw)
  if (!parsed) return false
  if (parsed.family === 4) {
    // 127.0.0.0/8
    return (parsed.value >> 24n) === 127n
  }
  // ::1
  return parsed.value === 1n
}

function isPrivateParsedIp(family, val) {
  if (family === 4) {
    const a = Number((val >> 24n) & 0xffn)
    const b = Number((val >> 16n) & 0xffn)
    if (a === 127) return true // 127.0.0.0/8 loopback
    if (a === 10) return true // 10.0.0.0/8 RFC1918
    if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true // 192.168.0.0/16 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT / Tailscale
    if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local
    return false
  }
  if (val === 1n) return true // ::1
  const topByte = Number((val >> 120n) & 0xffn)
  if ((topByte & 0xfe) === 0xfc) return true // fc00::/7 ULA
  const top10 = Number((val >> 118n) & 0x3ffn)
  if (top10 === 0x3fa) return true // fe80::/10 link-local
  return false
}

export function isPrivateIp(raw) {
  const parsed = parseNormalizedIp(raw)
  if (!parsed) return false
  return isPrivateParsedIp(parsed.family, parsed.value)
}

export function compileProxyIpRules(entries) {
  const compiled = []
  for (const item of entries || []) {
    const r = parseProxyIpRule(item)
    if (r.ok) compiled.push(r.rule)
  }
  return compiled
}

export function isAllowedPeerIp(rawIp, compiledRules) {
  const parsed = parseNormalizedIp(rawIp)
  if (!parsed) return false
  if (isLoopbackIp(parsed.normalized)) return true
  for (const rule of compiledRules || []) {
    if (rule.family !== parsed.family) continue
    if ((parsed.value & rule.mask) === rule.network) return true
  }
  return false
}

// ---------------- Host / Domain / Origin 校验 ----------------

function defaultPortForProto(proto) {
  return proto === 'https' ? '443' : '80'
}

/**
 * 解析 HTTP Host / authority（不允许 scheme、路径、空白、用户信息或通配符）。
 * 返回 { hostname, port, host, isLoopback } 或 null。
 */
export function parseAuthority(raw) {
  if (typeof raw !== 'string') return null
  const s = raw.trim()
  if (!s || s.length > 255) return null
  if (/[\s/\\?#@,*]/.test(s) || /[\x00-\x1f\x7f]/.test(s)) return null
  let url = null
  try {
    url = new URL('http://' + s)
  } catch (e) {
    return null
  }
  if (!url.hostname || url.pathname !== '/' || url.search || url.hash || url.username || url.password) {
    return null
  }
  const hostname = url.hostname.toLowerCase()
  const rawHostPortMatch = s.startsWith('[')
    ? /^\[\S+\](?::(\d+))?$/.exec(s)
    : /^[^:]+(?::(\d+))?$/.exec(s)
  if (!rawHostPortMatch) return null
  let port = ''
  if (rawHostPortMatch[1] !== undefined) {
    const pNum = Number(rawHostPortMatch[1])
    if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return null
    port = String(pNum)
  }
  const host = port ? `${hostname}:${port}` : hostname
  const unbracketed = hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
  const loopback = unbracketed === 'localhost' || isLoopbackIp(unbracketed)
  return { hostname, port, host, isLoopback: loopback }
}

/**
 * 解析并校验白名单域名条目（兼容用户误粘贴的 http(s):// 前缀或末尾 /，但严格拒绝通配符和路径）。
 */
export function parseAllowedDomainEntry(raw) {
  if (typeof raw !== 'string') return { ok: false, error: '域名条目必须为字符串' }
  let s = raw.trim()
  if (!s) return { ok: false, error: '域名条目不能为空' }
  if (s.includes('*')) {
    return { ok: false, error: `安全限制：不允许使用通配符域名（${raw.trim()}），请填写精确域名或 Host` }
  }
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s)
      if ((u.pathname && u.pathname !== '/') || u.search || u.hash || u.username || u.password) {
        return { ok: false, error: `域名条目不能包含路径或参数：${raw.trim()}` }
      }
      s = u.host
    } catch (e) {
      return { ok: false, error: `无效的域名或 URL：${raw.trim()}` }
    }
  }
  const parsed = parseAuthority(s)
  if (!parsed) {
    return { ok: false, error: `无效的域名或 Host 格式：${raw.trim()}` }
  }
  if (parsed.hostname === '0.0.0.0' || parsed.hostname === '[::]') {
    return { ok: false, error: `安全限制：不允许将 ${parsed.hostname} 加入域名白名单` }
  }
  return { ok: true, authority: parsed }
}

export function hostMatchesAllowed(parsedHost, allowedAuthorities, externalProto, allowLoopbackHost) {
  if (!parsedHost) return false
  if (parsedHost.isLoopback) {
    return allowLoopbackHost === true
  }
  const defPort = defaultPortForProto(externalProto)
  const reqEffectivePort = parsedHost.port || defPort
  for (const allowed of allowedAuthorities || []) {
    if (allowed.hostname !== parsedHost.hostname) continue
    if (allowed.port) {
      if (reqEffectivePort === allowed.port) return true
    } else {
      if (!parsedHost.port || parsedHost.port === defPort) return true
    }
  }
  return false
}

function canonicalOriginAuthority(parsedHost, proto) {
  const defPort = defaultPortForProto(proto)
  if (!parsedHost.port || parsedHost.port === defPort) {
    return parsedHost.hostname
  }
  return `${parsedHost.hostname}:${parsedHost.port}`
}

// ---------------- Header / 密钥 / 配置校验 ----------------

export function readHeader(headers, name) {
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

export function generateProxySecret() {
  return randomBytes(32).toString('hex')
}

export function safeSecretEquals(supplied, expected) {
  if (typeof supplied !== 'string' || typeof expected !== 'string' || !supplied || !expected) return false
  const a = createHmac('sha256', 'dsh-wua-proxy-secret-cmp').update(supplied).digest()
  const b = createHmac('sha256', 'dsh-wua-proxy-secret-cmp').update(expected).digest()
  return timingSafeEqual(a, b)
}

export function parseForwardedProto(headers) {
  const xfp = readHeader(headers, 'x-forwarded-proto')
  if (xfp !== null) {
    const parts = xfp.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
    if (parts.length === 0) return { ok: false, proto: null }
    const unique = new Set(parts)
    if (unique.size !== 1) return { ok: false, proto: null }
    const p = parts[0]
    if (p !== 'http' && p !== 'https') return { ok: false, proto: null }
    return { ok: true, proto: p }
  }
  const fwd = readHeader(headers, 'forwarded')
  if (fwd !== null) {
    const matches = [...fwd.matchAll(/(?:^|[;,\s])proto=(https?|"(?:https?)")/gi)]
    if (matches.length > 0) {
      const vals = new Set(matches.map((m) => m[1].replace(/"/g, '').toLowerCase()))
      if (vals.size !== 1) return { ok: false, proto: null }
      const p = [...vals][0]
      return { ok: true, proto: p }
    }
  }
  return { ok: true, proto: null }
}

/**
 * 提取真实客户端 IP（防 XFF 左侧伪造绕过限流）：
 * 从 X-Forwarded-For 最右侧向左扫描，取第一个不在可信反代集合中的合法 IP；
 * 若无 XFF 则回退至 X-Real-IP / CF-Connecting-IP / TCP peer IP。
 */
export function extractClientIp(headers, peerIp, compiledProxyRules) {
  const xff = readHeader(headers, 'x-forwarded-for')
  if (xff) {
    const parts = xff.split(',').map((s) => normalizeIp(s)).filter(Boolean)
    for (let i = parts.length - 1; i >= 0; i--) {
      if (!isAllowedPeerIp(parts[i], compiledProxyRules)) {
        return parts[i]
      }
    }
    if (parts.length > 0) return parts[0]
  }
  const xReal = normalizeIp(readHeader(headers, 'x-real-ip') || '')
  if (xReal && !isAllowedPeerIp(xReal, compiledProxyRules)) return xReal
  const cf = normalizeIp(readHeader(headers, 'cf-connecting-ip') || '')
  if (cf && !isAllowedPeerIp(cf, compiledProxyRules)) return cf
  return normalizeIp(peerIp || '') || null
}

/**
 * 校验单个进入网关的 HTTP 或 WebSocket 请求（纯函数，便于单测）。
 * 返回 { ok: true, externalProto, effectiveHost, clientIp, peerIp }
 * 或 { ok: false, status: 400|403, reason: string }。
 */
export function evaluateGatewayRequest(req, policy, { isUpgrade = false } = {}) {
  const rawPeerIp = req?.socket?.remoteAddress ? String(req.socket.remoteAddress) : ''
  const peerIp = normalizeIp(rawPeerIp)
  if (!peerIp || !isAllowedPeerIp(peerIp, policy.compiledProxyRules)) {
    return { ok: false, status: 403, reason: 'peer_ip_denied', peerIp: rawPeerIp || null }
  }
  const isLoopbackPeer = isLoopbackIp(peerIp)

  // 2. 共享密钥校验（默认开启，任何请求进入反代端口均须携带正确密钥头）
  if (policy.requireSecret) {
    const supplied = readHeader(req.headers, PROXY_SECRET_HEADER)
    if (!supplied || !safeSecretEquals(supplied.trim(), policy.secret)) {
      return { ok: false, status: 403, reason: 'proxy_secret_invalid', peerIp }
    }
  }

  // 3. 解析 Host / X-Forwarded-Host（防 X-Forwarded-Host 伪造绕过 Host 或 HTTPS 校验）
  const rawHost = readHeader(req.headers, 'host')
  const parsedHost = parseAuthority(rawHost)
  if (!parsedHost) {
    return { ok: false, status: 400, reason: 'invalid_host', peerIp }
  }

  const rawXfh = readHeader(req.headers, 'x-forwarded-host')
  let parsedXfh = null
  if (rawXfh !== null && rawXfh.trim() !== '') {
    parsedXfh = parseAuthority(rawXfh)
    if (!parsedXfh) {
      return { ok: false, status: 400, reason: 'invalid_forwarded_host', peerIp }
    }
  }

  // 4. 解析并校验外部协议（HTTPS 来源强制校验）
  const protoRes = parseForwardedProto(req.headers)
  if (!protoRes.ok) {
    return { ok: false, status: 400, reason: 'invalid_forwarded_proto', peerIp }
  }
  const externalProto = protoRes.proto || 'http'

  // 决定有效 Host：
  // - 若 Host 本身已命中允许域名白名单，直接采用 Host（忽略可能未被上游反代剥离的 X-Forwarded-Host）；
  // - 否则若存在合法非回环的 X-Forwarded-Host 且命中白名单，采用 X-Forwarded-Host；
  // - 绝不允许 X-Forwarded-Host 伪造回环 Host 绕过 HTTPS 校验。
  const hostAllowedExternal = !parsedHost.isLoopback
    && hostMatchesAllowed(parsedHost, policy.compiledDomains, externalProto, false)
  let effectiveHost = parsedHost
  if (!hostAllowedExternal && parsedXfh !== null) {
    if (parsedXfh.isLoopback) {
      return { ok: false, status: 403, reason: 'host_not_allowed', peerIp, host: parsedXfh.host }
    }
    effectiveHost = parsedXfh
  }

  const hasAnyProxyHeader = parsedXfh !== null
    || protoRes.proto !== null
    || readHeader(req.headers, 'x-forwarded-for') !== null
    || readHeader(req.headers, 'forwarded') !== null
  const isPureLoopback = isLoopbackPeer && effectiveHost.isLoopback && !hasAnyProxyHeader
  if (policy.requireHttps && !isPureLoopback && externalProto !== 'https') {
    return { ok: false, status: 403, reason: 'https_required', peerIp }
  }

  // 5. 域名 / Host 白名单校验（loopback Host 仅允许来自 loopback TCP peer 且无外部反代头）
  if (!hostMatchesAllowed(effectiveHost, policy.compiledDomains, externalProto, isLoopbackPeer && parsedXfh === null)) {
    return { ok: false, status: 403, reason: 'host_not_allowed', peerIp, host: effectiveHost.host }
  }

  // 6. Origin & Sec-Fetch-Site 反 CSRF / 反 CSWSH 校验
  const method = typeof req?.method === 'string' ? req.method.toUpperCase() : 'GET'
  const isSafeMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS'
  const urlStr = typeof req?.url === 'string' ? req.url : '/'
  let pathname = '/'
  try {
    pathname = new URL(urlStr, 'http://dsh.invalid').pathname
  } catch (e) {
    return { ok: false, status: 400, reason: 'invalid_url', peerIp }
  }
  const isSensitivePath = pathname.startsWith('/api/')
    || pathname === '/api'
    || (pathname.startsWith('/dsh-webui-auth/') && !(isSafeMethod && pathname === '/dsh-webui-auth/login'))

  const expectedOrigin = `${externalProto}://${canonicalOriginAuthority(effectiveHost, externalProto)}`
  const rawOrigin = readHeader(req.headers, 'origin')

  if (isUpgrade) {
    if (!rawOrigin) {
      return { ok: false, status: 403, reason: 'ws_origin_missing', peerIp }
    }
  }

  if (rawOrigin !== null) {
    const trimmedOrigin = rawOrigin.trim()
    if (trimmedOrigin === 'null') {
      if (isUpgrade || !isSafeMethod || isSensitivePath) {
        return { ok: false, status: 403, reason: 'origin_null_denied', peerIp }
      }
    } else {
      let originUrl = null
      try {
        originUrl = new URL(trimmedOrigin)
      } catch (e) {
        return { ok: false, status: 403, reason: 'origin_invalid', peerIp }
      }
      if (originUrl.origin.toLowerCase() !== expectedOrigin.toLowerCase()) {
        return { ok: false, status: 403, reason: 'origin_mismatch', peerIp }
      }
    }
  } else if (!isSafeMethod) {
    // 写请求缺少 Origin 时，若携带 Referer 则必须同源
    const rawReferer = readHeader(req.headers, 'referer')
    if (rawReferer) {
      let refUrl = null
      try {
        refUrl = new URL(rawReferer)
      } catch (e) {
        return { ok: false, status: 403, reason: 'referer_invalid', peerIp }
      }
      if (refUrl.origin.toLowerCase() !== expectedOrigin.toLowerCase()) {
        return { ok: false, status: 403, reason: 'referer_mismatch', peerIp }
      }
    }
  }

  const secFetchSite = (readHeader(req.headers, 'sec-fetch-site') || '').trim().toLowerCase()
  const secFetchMode = (readHeader(req.headers, 'sec-fetch-mode') || '').trim().toLowerCase()
  const secFetchDest = (readHeader(req.headers, 'sec-fetch-dest') || '').trim().toLowerCase()
  const isTopLevelNav = isSafeMethod && !isUpgrade && secFetchMode === 'navigate' && secFetchDest === 'document'
  if (secFetchSite && !isTopLevelNav) {
    if ((isUpgrade || !isSafeMethod || isSensitivePath) && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
      return { ok: false, status: 403, reason: 'cross_site_denied', peerIp }
    }
  }

  const clientIp = extractClientIp(req.headers, peerIp, policy.compiledProxyRules)
  return {
    ok: true,
    peerIp,
    clientIp,
    isLoopbackPeer,
    externalProto,
    effectiveHost,
    expectedOrigin,
  }
}

// ---------------- 上游与响应头改写工具 ----------------

export function formatUpstreamHostHeader(upstream) {
  const host = upstream.host.includes(':') && !upstream.host.startsWith('[')
    ? `[${upstream.host}]`
    : upstream.host
  const defPort = upstream.protocol === 'https:' ? 443 : 80
  return upstream.port === defPort ? host : `${host}:${upstream.port}`
}

export function buildUpstreamHeaders(reqHeaders, upstream, evalResult, hopSecret, { isUpgrade = false } = {}) {
  const out = {}
  const connTokens = new Set()
  const rawConn = readHeader(reqHeaders, 'connection')
  if (rawConn) {
    for (const part of rawConn.split(',')) {
      const t = part.trim().toLowerCase()
      if (t) connTokens.add(t)
    }
  }

  for (const [rawKey, value] of Object.entries(reqHeaders || {})) {
    if (value === undefined) continue
    const key = rawKey.toLowerCase()
    if (STRIP_INCOMING_HEADERS.has(key)) continue
    if (!isUpgrade && (HOP_BY_HOP_HEADERS.has(key) || connTokens.has(key))) continue
    if (isUpgrade && key !== 'connection' && key !== 'upgrade' && (HOP_BY_HOP_HEADERS.has(key) || connTokens.has(key))) continue
    if (key === 'host' || key === 'origin' || key === 'referer') continue
    out[key] = value
  }

  const upstreamHost = formatUpstreamHostHeader(upstream)
  const upstreamOrigin = `${upstream.protocol}//${upstreamHost}`
  out.host = upstreamHost

  if (readHeader(reqHeaders, 'origin') !== null) {
    out.origin = upstreamOrigin
  }
  const rawReferer = readHeader(reqHeaders, 'referer')
  if (rawReferer) {
    try {
      const u = new URL(rawReferer)
      if (u.origin.toLowerCase() === evalResult.expectedOrigin.toLowerCase()) {
        out.referer = upstreamOrigin + u.pathname + u.search + u.hash
      }
    } catch (e) { /* drop malformed referer */ }
  }

  if (evalResult.clientIp) {
    out['x-forwarded-for'] = evalResult.clientIp
    out[GATEWAY_CLIENT_IP_HEADER] = evalResult.clientIp
  }
  out[GATEWAY_HOP_HEADER] = hopSecret
  out[GATEWAY_PROTO_HEADER] = evalResult.externalProto

  if (isUpgrade) {
    out.connection = 'Upgrade'
    const upg = readHeader(reqHeaders, 'upgrade')
    if (upg) out.upgrade = upg
  }
  return out
}

export function rewriteUpstreamResponseHeaders(resHeaders, upstream, externalProto) {
  const out = {}
  const upstreamHost = formatUpstreamHostHeader(upstream)
  const upstreamOrigin = `${upstream.protocol}//${upstreamHost}`.toLowerCase()

  for (const [rawKey, value] of Object.entries(resHeaders || {})) {
    if (value === undefined) continue
    const key = rawKey.toLowerCase()
    if (key === 'location' && typeof value === 'string') {
      try {
        const u = new URL(value)
        if (u.origin.toLowerCase() === upstreamOrigin) {
          out[key] = u.pathname + u.search + u.hash
          continue
        }
      } catch (e) { /* relative location, pass through */ }
      out[key] = value
      continue
    }
    if (key === 'set-cookie' && externalProto === 'https') {
      const list = Array.isArray(value) ? value : [value]
      out[key] = list.map((cookie) => (/(?:^|;\s*)secure(?:\s*;|$)/i.test(cookie) ? cookie : `${cookie}; Secure`))
      continue
    }
    out[key] = value
  }
  return out
}

// ---------------- 配置规范化、网卡枚举与绑定计算 ----------------

export function defaultProxyConfig(upstreamPort = 3080) {
  const basePort = Number.isInteger(upstreamPort) && upstreamPort >= 1024 && upstreamPort < 65535
    ? upstreamPort + 1
    : 3081
  return {
    v: 1,
    port: basePort,
    bindHost: 'auto',
    allowedDomains: [],
    allowedProxyIps: [],
    requireSecret: true,
    secret: generateProxySecret(),
    requireHttps: true,
    autoStart: false,
    desiredRunning: false,
  }
}

export function splitListInput(val) {
  if (Array.isArray(val)) return val.map((x) => String(x || '').trim()).filter(Boolean)
  if (typeof val === 'string') return val.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return []
}

export function validateProxyConfig(input, existingConfig, upstreamPort = null) {
  const base = existingConfig || defaultProxyConfig(upstreamPort || 3080)
  const rawPort = input.port !== undefined ? Number(input.port) : base.port
  if (!Number.isInteger(rawPort) || rawPort < 1024 || rawPort > 65535) {
    return { ok: false, error: 'port-invalid', message: '监听端口须为 1024–65535 之间的整数' }
  }
  if (upstreamPort && rawPort === upstreamPort) {
    return { ok: false, error: 'port-conflict', message: `反代端口不能与 DSH 本机端口（${upstreamPort}）相同` }
  }

  const rawBind = input.bindHost !== undefined ? String(input.bindHost).trim() : base.bindHost
  let bindHost = rawBind || 'auto'
  if (bindHost !== 'auto' && bindHost !== '0.0.0.0' && bindHost !== '::') {
    const normBind = normalizeIp(bindHost)
    if (!normBind) {
      return { ok: false, error: 'bind-host-invalid', message: `无效的监听绑定地址：${bindHost}` }
    }
    bindHost = normBind
  }

  const rawDomains = input.allowedDomains !== undefined ? splitListInput(input.allowedDomains) : base.allowedDomains
  if (rawDomains.length > MAX_ALLOWED_DOMAINS) {
    return { ok: false, error: 'domains-limit', message: `允许域名数量不能超过 ${MAX_ALLOWED_DOMAINS} 条` }
  }
  const allowedDomains = []
  const seenDomains = new Set()
  for (const d of rawDomains) {
    const res = parseAllowedDomainEntry(d)
    if (!res.ok) {
      return { ok: false, error: 'domain-invalid', message: res.error }
    }
    if (!seenDomains.has(res.authority.host)) {
      seenDomains.add(res.authority.host)
      allowedDomains.push(res.authority.host)
    }
  }

  const rawIps = input.allowedProxyIps !== undefined ? splitListInput(input.allowedProxyIps) : base.allowedProxyIps
  if (rawIps.length > MAX_ALLOWED_PROXY_IPS) {
    return { ok: false, error: 'ips-limit', message: `反代来源 IP/CIDR 数量不能超过 ${MAX_ALLOWED_PROXY_IPS} 条` }
  }
  const allowedProxyIps = []
  const seenIps = new Set()
  for (const ipItem of rawIps) {
    const res = parseProxyIpRule(ipItem)
    if (!res.ok) {
      return { ok: false, error: 'proxy-ip-invalid', message: res.error }
    }
    if (!seenIps.has(res.rule.canonical)) {
      seenIps.add(res.rule.canonical)
      allowedProxyIps.push(res.rule.canonical)
    }
  }

  // 安全约束：未配置任何外部反代来源 IP 时，禁止显式绑定非回环网卡（防无意义对外暴露）
  const hasRemoteIp = allowedProxyIps.some((entry) => !isLoopbackIp(entry.split('/')[0]))
  if (!hasRemoteIp && bindHost !== 'auto' && !isLoopbackIp(bindHost)) {
    return {
      ok: false,
      error: 'remote-ip-required',
      message: '绑定对外网卡（如 0.0.0.0 或局域网 IP）前，请先在「反代来源 IP / CIDR」中填写允许连接的反代服务器 IP；本机反代请保持「自动」或 127.0.0.1',
    }
  }

  const requireSecret = input.requireSecret !== undefined ? Boolean(input.requireSecret) : Boolean(base.requireSecret)
  const requireHttps = input.requireHttps !== undefined ? Boolean(input.requireHttps) : Boolean(base.requireHttps)
  const autoStart = input.autoStart !== undefined ? Boolean(input.autoStart) : Boolean(base.autoStart)
  const desiredRunning = input.desiredRunning !== undefined ? Boolean(input.desiredRunning) : Boolean(base.desiredRunning)
  const secret = (typeof base.secret === 'string' && base.secret.length >= 32) ? base.secret : generateProxySecret()

  return {
    ok: true,
    config: {
      v: 1,
      port: rawPort,
      bindHost,
      allowedDomains,
      allowedProxyIps,
      requireSecret,
      secret,
      requireHttps,
      autoStart,
      desiredRunning,
    },
  }
}

export function resolveEffectiveBindHost(config) {
  if (config.bindHost && config.bindHost !== 'auto') {
    return { host: config.bindHost, ipv6Only: config.bindHost === '::' ? false : undefined }
  }
  const rules = compileProxyIpRules(config.allowedProxyIps)
  const hasRemote = rules.some((r) => !(r.family === 4 ? (r.network >> 24n) === 127n : r.network === 1n && r.prefix === 128))
  if (!hasRemote) {
    return { host: '127.0.0.1', ipv6Only: undefined }
  }
  const hasIpv6 = rules.some((r) => r.family === 6)
  return hasIpv6 ? { host: '::', ipv6Only: false } : { host: '0.0.0.0', ipv6Only: undefined }
}

export function listLocalNetworkInterfaces() {
  const out = []
  try {
    const map = networkInterfaces()
    for (const [ifaceName, addrs] of Object.entries(map || {})) {
      for (const info of addrs || []) {
        if (!info || info.internal || !info.address) continue
        const addr = normalizeIp(info.address)
        if (!addr) continue
        // 跳过 IPv6 链路本地 fe80::（需 zone id，跨机不可用）
        if (info.family === 'IPv6' && addr.startsWith('fe80:')) continue
        out.push({
          name: ifaceName,
          address: addr,
          family: info.family === 'IPv6' || info.family === 6 ? 'IPv6' : 'IPv4',
          isPrivate: isPrivateIp(addr),
        })
      }
    }
  } catch (e) { /* ignore */ }
  return out
}

export function hasPublicProxyIp(config) {
  const rules = compileProxyIpRules(config.allowedProxyIps)
  return rules.some((r) => !r.isPrivate)
}

// ---------------- 反向代理网关服务主体 ----------------

export class ReverseProxyGateway {
  /**
   * @param {{
   *   hopSecret?: string,
   *   logger?: { info?: Function, warn?: Function, error?: Function },
   *   onBlocked?: (reason: string, detail: Record<string, unknown>) => void,
   * }} options
   */
  constructor(options = {}) {
    this.hopSecret = options.hopSecret || randomBytes(32).toString('hex')
    this._logger = options.logger || null
    this._onBlocked = typeof options.onBlocked === 'function' ? options.onBlocked : null
    this._server = null
    this._config = null
    this._policy = null
    this._upstream = null
    this._listenInfo = null
    this._httpAgent = null
    this._httpsAgent = null
    /** @type {Set<import('node:net').Socket>} */
    this._sockets = new Set()
    /** @type {Set<import('node:net').Socket>} */
    this._wsSockets = new Set()
    /** @type {Map<string, number>} */
    this._blockedAuditThrottle = new Map()
    this._stats = {
      startedAt: null,
      blockedTcp: 0,
      blockedHttp: 0,
      proxiedHttp: 0,
      proxiedWs: 0,
    }
  }

  get running() {
    return this._server !== null && this._server.listening
  }

  getStatus() {
    return {
      running: this.running,
      listenHost: this._listenInfo ? this._listenInfo.host : null,
      listenPort: this._listenInfo ? this._listenInfo.port : null,
      upstream: this._upstream ? `${this._upstream.protocol}//${formatUpstreamHostHeader(this._upstream)}` : null,
      startedAt: this._stats.startedAt,
      activeConnections: this._sockets.size,
      activeWebSockets: this._wsSockets.size,
      blockedTcp: this._stats.blockedTcp,
      blockedHttp: this._stats.blockedHttp,
      blockedTotal: this._stats.blockedTcp + this._stats.blockedHttp,
      proxiedHttp: this._stats.proxiedHttp,
      proxiedWs: this._stats.proxiedWs,
    }
  }

  _compilePolicy(config) {
    const compiledDomains = []
    for (const d of config.allowedDomains || []) {
      const parsed = parseAuthority(d)
      if (parsed) compiledDomains.push(parsed)
    }
    return {
      compiledDomains,
      compiledProxyRules: compileProxyIpRules(config.allowedProxyIps),
      requireSecret: Boolean(config.requireSecret),
      secret: String(config.secret || ''),
      requireHttps: Boolean(config.requireHttps),
    }
  }

  _recordBlocked(reason, detail) {
    if (!this._onBlocked) return
    const key = `${reason}|${detail?.ip || ''}`
    const now = Date.now()
    const last = this._blockedAuditThrottle.get(key) || 0
    if (now - last < 60_000) return
    this._blockedAuditThrottle.set(key, now)
    if (this._blockedAuditThrottle.size > 512) {
      for (const [k, ts] of this._blockedAuditThrottle) {
        if (now - ts >= 60_000) this._blockedAuditThrottle.delete(k)
      }
    }
    try {
      this._onBlocked(reason, detail)
    } catch (e) { /* ignore */ }
  }

  /** 热更新运行中的策略，并立即断开不再位于新白名单内的在连 Socket。 */
  updateLivePolicy(config) {
    this._config = config
    this._policy = this._compilePolicy(config)
    if (!this.running) return
    for (const sock of [...this._sockets]) {
      const peer = sock.remoteAddress ? String(sock.remoteAddress) : ''
      if (!peer) continue
      if (!isAllowedPeerIp(peer, this._policy.compiledProxyRules)) {
        this._safeDestroy(sock)
      }
    }
  }

  /**
   * 启动反代网关监听。
   * @param {object} config 经 validateProxyConfig 校验通过的配置
   * @param {{ protocol: 'http:' | 'https:', host: string, port: number }} upstream DSH 回环上游目标
   */
  async start(config, upstream) {
    if (!upstream || !upstream.host || !Number.isInteger(upstream.port)) {
      throw new Error('upstream-unavailable')
    }
    if (config.port === upstream.port) {
      throw new Error('port-conflict')
    }
    if (this.running) {
      await this.stop()
    }

    this._config = config
    this._policy = this._compilePolicy(config)
    this._upstream = {
      protocol: upstream.protocol === 'https:' ? 'https:' : 'http:',
      host: upstream.host,
      port: upstream.port,
    }

    this._httpAgent = new HttpAgent({ keepAlive: true, keepAliveMsecs: 15_000, maxSockets: 128 })
    this._httpsAgent = new HttpsAgent({ keepAlive: true, keepAliveMsecs: 15_000, maxSockets: 128 })

    const bind = resolveEffectiveBindHost(config)
    const server = createHttpServer()
    server.headersTimeout = 15_000
    server.keepAliveTimeout = 30_000
    server.requestTimeout = 0 // 不截断长连接 SSE 响应

    // Layer 1: TCP 连接建立瞬间 Fail-Closed 校验
    server.on('connection', (socket) => {
      const rawIp = socket.remoteAddress ? String(socket.remoteAddress) : ''
      const policy = this._policy
      if (!policy || !isAllowedPeerIp(rawIp, policy.compiledProxyRules)) {
        this._stats.blockedTcp += 1
        this._recordBlocked('tcp_ip_denied', { ip: rawIp || null })
        this._safeDestroy(socket)
        return
      }
      this._trackSocket(socket, false)
    })

    server.on('clientError', (_err, socket) => {
      try {
        if (socket && socket.writable && !socket.destroyed) {
          socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
        }
      } catch (e) { /* ignore */ }
      this._safeDestroy(socket)
    })

    server.on('request', (req, res) => {
      this._handleHttp(req, res)
    })

    server.on('upgrade', (req, socket, head) => {
      this._handleUpgrade(req, socket, head)
    })

    await new Promise((resolve, reject) => {
      const onError = (err) => {
        server.removeListener('listening', onListening)
        reject(err)
      }
      const onListening = () => {
        server.removeListener('error', onError)
        resolve()
      }
      server.once('error', onError)
      server.once('listening', onListening)
      const listenOpts = { port: config.port, host: bind.host }
      if (bind.ipv6Only !== undefined) listenOpts.ipv6Only = bind.ipv6Only
      server.listen(listenOpts)
    })

    const addr = server.address()
    const actualPort = (addr && typeof addr === 'object' && typeof addr.port === 'number') ? addr.port : config.port
    const actualHost = (addr && typeof addr === 'object' && typeof addr.address === 'string') ? addr.address : bind.host

    this._server = server
    this._listenInfo = { host: actualHost, port: actualPort }
    this._stats.startedAt = new Date().toISOString()

    server.on('error', (err) => {
      try {
        this._logger?.warn?.('[dsh-webui-auth] proxy server error: ' + (err?.message || String(err)))
      } catch (e) { /* ignore */ }
    })

    return this.getStatus()
  }

  /** 立即关闭监听并销毁全部活跃 HTTP / WebSocket 连接与上游连接池。 */
  async stop() {
    const server = this._server
    const httpAgent = this._httpAgent
    const httpsAgent = this._httpsAgent
    this._server = null
    this._httpAgent = null
    this._httpsAgent = null
    this._listenInfo = null
    this._stats.startedAt = null

    for (const sock of [...this._sockets]) {
      this._safeDestroy(sock)
    }
    this._sockets.clear()
    this._wsSockets.clear()

    try { if (httpAgent) httpAgent.destroy() } catch (e) { /* ignore */ }
    try { if (httpsAgent) httpsAgent.destroy() } catch (e) { /* ignore */ }

    if (!server) return
    await new Promise((resolve) => {
      try {
        server.close(() => resolve())
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections()
      } catch (e) {
        resolve()
      }
    })
  }

  _trackSocket(socket, isWs) {
    if (!socket) return
    this._sockets.add(socket)
    if (isWs) this._wsSockets.add(socket)
    if (typeof socket.once === 'function') {
      socket.once('close', () => {
        this._sockets.delete(socket)
        this._wsSockets.delete(socket)
      })
    }
  }

  _safeDestroy(socket) {
    try {
      if (socket && !socket.destroyed && typeof socket.destroy === 'function') {
        socket.destroy()
      }
    } catch (e) { /* ignore */ }
  }

  _handleHttp(req, res) {
    const policy = this._policy
    const upstream = this._upstream
    if (!policy || !upstream) {
      res.writeHead(503, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' })
      res.end('Service Unavailable')
      return
    }

    const check = evaluateGatewayRequest(req, policy, { isUpgrade: false })
    if (!check.ok) {
      this._stats.blockedHttp += 1
      this._recordBlocked(check.reason, { ip: check.peerIp || null, host: check.host || null })
      res.writeHead(check.status, {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
      })
      res.end(check.status === 400 ? 'Bad Request' : 'Forbidden')
      return
    }

    this._stats.proxiedHttp += 1
    const headers = buildUpstreamHeaders(req.headers, upstream, check, this.hopSecret, { isUpgrade: false })
    const transport = upstream.protocol === 'https:' ? httpsRequest : httpRequest
    const reqOpts = {
      protocol: upstream.protocol,
      hostname: upstream.host,
      port: upstream.port,
      method: req.method,
      path: req.url || '/',
      headers,
      agent: upstream.protocol === 'https:' ? this._httpsAgent : this._httpAgent,
    }

    const proxyReq = transport(reqOpts, (proxyRes) => {
      const outHeaders = rewriteUpstreamResponseHeaders(proxyRes.headers, upstream, check.externalProto)
      res.writeHead(proxyRes.statusCode || 502, outHeaders)
      proxyRes.pipe(res)
      proxyRes.on('error', () => {
        if (!res.destroyed) res.destroy()
      })
    })

    proxyReq.on('error', () => {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(502, {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
        })
        res.end('Bad Gateway')
      } else if (!res.destroyed) {
        res.destroy()
      }
    })

    req.on('aborted', () => proxyReq.destroy())
    res.on('close', () => {
      if (!res.writableEnded) proxyReq.destroy()
    })

    req.pipe(proxyReq)
  }

  _handleUpgrade(req, clientSocket, head) {
    const policy = this._policy
    const upstream = this._upstream
    const rejectUpgrade = (status, text) => {
      try {
        if (clientSocket && clientSocket.writable && !clientSocket.destroyed) {
          clientSocket.end(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
        }
      } catch (e) { /* ignore */ }
      this._safeDestroy(clientSocket)
    }

    if (!policy || !upstream) {
      rejectUpgrade(503, 'Service Unavailable')
      return
    }

    const check = evaluateGatewayRequest(req, policy, { isUpgrade: true })
    if (!check.ok) {
      this._stats.blockedHttp += 1
      this._recordBlocked(check.reason, { ip: check.peerIp || null, host: check.host || null })
      rejectUpgrade(check.status, check.status === 400 ? 'Bad Request' : 'Forbidden')
      return
    }

    const headers = buildUpstreamHeaders(req.headers, upstream, check, this.hopSecret, { isUpgrade: true })
    const transport = upstream.protocol === 'https:' ? httpsRequest : httpRequest
    const proxyReq = transport({
      protocol: upstream.protocol,
      hostname: upstream.host,
      port: upstream.port,
      method: 'GET',
      path: req.url || '/',
      headers,
      agent: false,
    })

    proxyReq.on('upgrade', (proxyRes, proxySocket, proxyHead) => {
      this._stats.proxiedWs += 1
      this._trackSocket(clientSocket, true)
      this._trackSocket(proxySocket, false)

      const outHeaders = rewriteUpstreamResponseHeaders(proxyRes.headers, upstream, check.externalProto)
      let rawResp = `HTTP/1.1 ${proxyRes.statusCode || 101} ${proxyRes.statusMessage || 'Switching Protocols'}\r\n`
      for (const [k, v] of Object.entries(outHeaders)) {
        if (Array.isArray(v)) {
          for (const item of v) rawResp += `${k}: ${item}\r\n`
        } else if (v !== undefined) {
          rawResp += `${k}: ${v}\r\n`
        }
      }
      rawResp += '\r\n'

      clientSocket.setTimeout(0)
      proxySocket.setTimeout(0)
      clientSocket.setNoDelay(true)
      proxySocket.setNoDelay(true)

      clientSocket.write(rawResp)
      if (proxyHead && proxyHead.length > 0) clientSocket.write(proxyHead)
      if (head && head.length > 0) proxySocket.write(head)

      proxySocket.pipe(clientSocket)
      clientSocket.pipe(proxySocket)

      const cleanup = () => {
        this._safeDestroy(clientSocket)
        this._safeDestroy(proxySocket)
      }
      clientSocket.once('error', cleanup)
      proxySocket.once('error', cleanup)
      clientSocket.once('close', () => this._safeDestroy(proxySocket))
      proxySocket.once('close', () => this._safeDestroy(clientSocket))
    })

    // 若上游拒绝升级（如 401/403），原样回传 HTTP 拒绝响应并关闭
    proxyReq.on('response', (proxyRes) => {
      const outHeaders = rewriteUpstreamResponseHeaders(proxyRes.headers, upstream, check.externalProto)
      let rawResp = `HTTP/1.1 ${proxyRes.statusCode || 403} ${proxyRes.statusMessage || 'Forbidden'}\r\n`
      for (const [k, v] of Object.entries(outHeaders)) {
        if (k === 'transfer-encoding') continue
        if (Array.isArray(v)) {
          for (const item of v) rawResp += `${k}: ${item}\r\n`
        } else if (v !== undefined) {
          rawResp += `${k}: ${v}\r\n`
        }
      }
      rawResp += 'connection: close\r\n\r\n'
      try {
        if (clientSocket.writable && !clientSocket.destroyed) {
          clientSocket.write(rawResp)
          proxyRes.on('end', () => this._safeDestroy(clientSocket))
          proxyRes.on('error', () => this._safeDestroy(clientSocket))
          proxyRes.pipe(clientSocket)
        } else {
          proxyRes.resume()
        }
      } catch (e) {
        this._safeDestroy(clientSocket)
      }
    })

    proxyReq.on('error', () => {
      rejectUpgrade(502, 'Bad Gateway')
    })

    clientSocket.once('error', () => proxyReq.destroy())
    proxyReq.end()
  }
}
