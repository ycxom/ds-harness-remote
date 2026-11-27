import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes, randomUUID } from 'node:crypto'
import { isIP } from 'node:net'
import { z } from 'zod'
import { clientDeviceDescriptorSchema, deviceRegistrationRequestSchema, deviceRefreshRequestSchema, parseWireJson } from '@dsh-remote/protocol'
import { ApiError, Store, hash, secret } from './store.js'
import { Gateway } from './gateway.js'
import { AttentionWebhookDispatcher, type AttentionWebhookOptions } from './attention-webhook.js'
import { buildIceServers, parseIceConfig, type IceConfig } from './ice.js'
import { Logger, type LogLevel } from './logger.js'
import {
  FORCE_TERMINATE_GRACE_MS_RANGE,
  HEARTBEAT_DISCONNECT_MS_MAX,
  HELLO_TIMEOUT_MS_RANGE,
  HEARTBEAT_INTERVAL_MS_RANGE,
  MAX_FRAMES_PER_SEC_RANGE,
  normalizeForceTerminateGraceMs,
  normalizeGatewayOptions,
  normalizeHeartbeatDisconnectMs,
  normalizeHeartbeatIntervalMs,
  normalizeHelloTimeoutMs,
  normalizeMaxFramesPerSec,
  parseAttentionWebhookUrl,
} from './config.js'

export interface Config {
  account: string
  password: string
  dataFile: string
  publicUrl: string
  qrOrigins?: readonly string[]
  allowRegistration?: boolean
  nativeWebOrigin?: string
  trustedProxyIps?: readonly string[]
  helloTimeoutMs?: number
  heartbeatIntervalMs?: number
  heartbeatDisconnectMs?: number
  forceTerminateGraceMs?: number
  maxFramesPerSec?: number
  logLevel?: LogLevel
  ice?: IceConfig
  attentionWebhookUrl?: string
  attentionWebhookOptions?: Omit<AttentionWebhookOptions, 'logger'>
}

/**
 * Timing configuration is normalized in one place (`config.ts`) so the CLI and
 * programmatic callers share the same bounds and fallbacks. These wrappers keep
 * the env-var parsing API used by `main.ts` and the tests, and never echo the
 * offending input in their warnings.
 */
export function parseHelloTimeout(val: string | undefined): number {
  return normalizeHelloTimeoutMs(val)
}

export function parseHeartbeatInterval(val: string | undefined): number {
  return normalizeHeartbeatIntervalMs(val)
}

export function parseHeartbeatDisconnect(val: string | undefined, heartbeatIntervalMs: number = HEARTBEAT_INTERVAL_MS_RANGE.fallback): number {
  return normalizeHeartbeatDisconnectMs(val, heartbeatIntervalMs)
}

export function parseForceTerminateGrace(val: string | undefined): number {
  return normalizeForceTerminateGraceMs(val)
}

export function parseMaxFramesPerSec(val: string | undefined): number {
  return normalizeMaxFramesPerSec(val)
}

export {
  normalizeGatewayOptions,
  normalizeHelloTimeoutMs,
  normalizeHeartbeatIntervalMs,
  normalizeHeartbeatDisconnectMs,
  normalizeForceTerminateGraceMs,
  normalizeMaxFramesPerSec,
  parseAttentionWebhookUrl,
  HELLO_TIMEOUT_MS_RANGE,
  HEARTBEAT_INTERVAL_MS_RANGE,
  HEARTBEAT_DISCONNECT_MS_MAX,
  FORCE_TERMINATE_GRACE_MS_RANGE,
  MAX_FRAMES_PER_SEC_RANGE,
}
export type { GatewayTimingOptions, NormalizedGatewayOptions } from './config.js'

const loginSchema = z.object({ email: z.string().min(1).max(254), password: z.string().min(1).max(1024) }).strict()
const registrationSchema = z.object({
  email: z.string().trim().max(254).pipe(z.email()),
  password: z.string().min(12).max(128),
}).strict()
const browserClientSchema = z.object({ hostId: z.string().min(1).max(36), device: clientDeviceDescriptorSchema }).strict()
const nativeWebTicketRequest = browserClientSchema.pick({ hostId: true })
const nativeWebRedeemRequest = z.object({
  ticket: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  device: clientDeviceDescriptorSchema,
}).strict()
const NATIVE_WEB_TICKET_LIFETIME_MS = 60_000
const MAX_NATIVE_WEB_TICKETS = 256

const publicDir = fileURLToPath(new URL('../dist/public/', import.meta.url))
function readAssets(): Map<string, Buffer> {
  if (!existsSync(publicDir)) return new Map()
  const assets = new Map<string, Buffer>()
  for (const entry of readdirSync(publicDir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue
    const file = join(entry.parentPath, entry.name)
    const path = file.slice(publicDir.length).replaceAll('\\', '/')
    assets.set(path, readFileSync(file))
  }
  return assets
}
async function body(req: IncomingMessage): Promise<unknown> {
  if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) throw new ApiError('INVALID_MESSAGE', 415)
  let length = 0
  const chunks: Buffer[] = []
  for await (const chunk of req) {
    length += chunk.length
    if (length > 16384) throw new ApiError('FRAME_TOO_LARGE', 413)
    chunks.push(chunk)
  }
  try { return parseWireJson(Buffer.concat(chunks)) } catch { throw new ApiError('INVALID_MESSAGE') }
}
/**
 * Normalize one bare IPv4/IPv6 literal to a single canonical form. IPv4-mapped
 * IPv6 addresses (e.g. ::ffff:127.0.0.1) collapse to plain IPv4, so a peer
 * observed through a dual-stack socket and a config entry compare equal.
 * Returns null for anything that is not a single IP literal: hostnames, ports,
 * CIDR ranges, comma-separated lists, bracketed hosts and zone identifiers.
 */
export function normalizeIp(value: string): string | null {
  const family = isIP(value)
  if (family === 4) return value.toLowerCase()
  if (family !== 6) return null
  let canonical: string
  try {
    canonical = new URL(`http://[${value}]/`).hostname.slice(1, -1)
  } catch { return null }
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical)
  if (!mapped) return canonical
  const high = Number.parseInt(mapped[1]!, 16), low = Number.parseInt(mapped[2]!, 16)
  return `${high >>> 8}.${high & 0xff}.${low >>> 8}.${low & 0xff}`
}
/** Validate and normalize the trusted proxy list at startup. Empty means disabled. */
export function normalizeTrustedProxyIps(values: readonly string[] = []): ReadonlySet<string> {
  const result = new Set<string>()
  for (const raw of values) {
    const value = raw.trim()
    const normalized = value === '' ? null : normalizeIp(value)
    if (normalized === null) throw new Error(`Invalid DSH_SERVER_TRUSTED_PROXY_IPS entry "${raw}": expected a bare IPv4/IPv6 address (no port, CIDR or hostname).`)
    result.add(normalized)
  }
  return result
}
function readSingleForwardedFor(req: IncomingMessage): string {
  let value: string | undefined
  let count = 0
  const raw = req.rawHeaders
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (raw[i]!.toLowerCase() !== 'x-forwarded-for') continue
    count++
    value = raw[i + 1]
  }
  if (count !== 1) throw new ApiError('INVALID_MESSAGE')
  return value!
}
/**
 * Resolve the address used for rate limiting. X-Forwarded-For is honored only
 * when the socket peer is a configured trusted proxy; that peer must send one
 * header holding exactly one IP literal, otherwise the request is rejected.
 */
export function clientAddress(req: IncomingMessage, trustedProxyIps: ReadonlySet<string>): string {
  const peer = normalizeIp(req.socket.remoteAddress ?? '')
  if (peer === null) throw new ApiError('INVALID_MESSAGE')
  if (!trustedProxyIps.has(peer)) return peer
  const forwarded = normalizeIp(readSingleForwardedFor(req))
  if (forwarded === null) throw new ApiError('INVALID_MESSAGE')
  return forwarded
}
export function createRemoteServer(config: Config) {
  if (!config.account.trim() || config.password.length < 12) throw new Error('DSH_SERVER_ACCOUNT and DSH_SERVER_PASSWORD (at least 12 characters) are required.')
  const url = new URL(config.publicUrl)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('DSH_SERVER_PUBLIC_URL must be an HTTP(S) origin.')
  const trustedProxyIps = normalizeTrustedProxyIps(config.trustedProxyIps)
  const qrOrigins = new Set([url.origin, ...(config.qrOrigins ?? []).map(value => {
    const alias = new URL(value)
    if (alias.origin !== value || !['http:', 'https:'].includes(alias.protocol)) throw new Error('DSH_SERVER_QR_ORIGINS entries must be HTTP(S) origins.')
    return alias.origin
  })])
  const nativeWeb = config.nativeWebOrigin ? new URL(config.nativeWebOrigin) : undefined
  if (nativeWeb && (nativeWeb.protocol !== 'https:' || nativeWeb.origin !== config.nativeWebOrigin ||
      !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/.test(nativeWeb.hostname) ||
      [...qrOrigins].some(origin => {
        const hostname = new URL(origin).hostname.replace(/\.$/, '')
        return hostname === nativeWeb.hostname || hostname.endsWith(`.${nativeWeb.hostname}`) || nativeWeb.hostname.endsWith(`.${hostname}`)
      }))) {
    throw new Error('DSH_SERVER_NATIVE_WEB_ORIGIN must be a separate HTTPS DNS suffix, distinct from every account entry.')
  }
  function requestOrigin(req: IncomingMessage): string | undefined {
    const peer = normalizeIp(req.socket.remoteAddress ?? '')
    const scheme = peer !== null && trustedProxyIps.has(peer) ? req.headers['x-forwarded-proto'] : 'http'
    const host = req.headers.host?.toLowerCase()
    if (host && (scheme === 'http' || scheme === 'https')) return `${scheme}://${host}`
  }
  // An empty string means the native suffix matched, but the request must never fall through to account routes.
  function nativeWebRequestOrigin(req: IncomingMessage): string | undefined {
    if (nativeWeb === undefined) return undefined
    const host = req.headers.host?.toLowerCase()
    const hostname = host?.split(':', 1)[0]?.replace(/\.$/, '')
    if (!hostname || (hostname !== nativeWeb.hostname && !hostname.endsWith(`.${nativeWeb.hostname}`))) return undefined
    const label = hostname.slice(0, -nativeWeb.hostname.length - 1)
    const origin = `https://${label}.${nativeWeb.host}`
    return /^[0-9a-f]{32}$/.test(label) && requestOrigin(req) === origin ? origin : ''
  }
  function qrOrigin(req: IncomingMessage): string {
    const candidate = requestOrigin(req)
    return candidate !== undefined && qrOrigins.has(candidate) ? candidate : url.origin
  }
  const ice = config.ice ?? parseIceConfig({})
  const attentionWebhookUrl = parseAttentionWebhookUrl(config.attentionWebhookUrl)
  const store = new Store(config.dataFile, config.account.trim(), config.password)
  const assets = readAssets()
  const sessions = new Map<string, { account: string; expiresAt: number }>()
  const nativeWebTickets = new Map<string, { hostId: string; sessionKey: string; origin: string; expiresAt: number }>()
  // Short-lived QR sign-in sessions. In memory only: a restart invalidates
  // pending scans instead of leaving half-approved credentials behind.
  const qrSessions = new Map<string, { expiresAt: number; approvedAccount?: string }>()
  function pruneQrSessions() {
    for (const [id, session] of qrSessions) if (session.expiresAt <= Date.now()) qrSessions.delete(id)
  }
  const limits = new Map<string, { count: number; until: number }>()
  function rate(key: string, max: number) {
    for (const [k, v] of limits) if (v.until < Date.now()) limits.delete(k)
    let entry = limits.get(key)
    if (!entry) { if (limits.size >= 4096) throw new ApiError('RATE_LIMITED', 429); entry = { count: 0, until: Date.now() + 60_000 }; limits.set(key, entry) }
    if (++entry.count > max) throw new ApiError('RATE_LIMITED', 429)
  }
  function accountCookieName(req: IncomingMessage): string {
    // A native launch can share a registrable domain with the account entry.
    // The browser rejects domain-scoped cookies with the __Host- prefix.
    return nativeWeb && requestOrigin(req)?.startsWith('https://') ? '__Host-dsh_session' : 'dsh_session'
  }
  function token(req: IncomingMessage): string {
    const authorization = req.headers.authorization
    if (authorization) return authorization.startsWith('Bearer ') ? authorization.slice(7) : ''
    const name = accountCookieName(req)
    return new RegExp(`(?:^|;\\s*)${name}=([A-Za-z0-9_-]+)(?=;|$)`).exec(req.headers.cookie ?? '')?.[1] ?? ''
  }
  function issueAccountSession(account: string) {
    const now = Date.now()
    for (const [key, session] of sessions) if (session.expiresAt <= now) sessions.delete(key)
    if (sessions.size >= 256) throw new ApiError('RATE_LIMITED', 429)
    const token = secret(), expiresAt = now + 8 * 3600_000
    sessions.set(hash(token), { account, expiresAt })
    return { token, expiresAt }
  }
  function accountAuth(req: IncomingMessage) {
    const key = hash(token(req))
    const session = sessions.get(key)
    if (!session || session.expiresAt <= Date.now()) {
      sessions.delete(key)
      throw new ApiError('ACCOUNT_AUTH_REQUIRED', 401)
    }
    return { key, ...session }
  }
  function deviceAuth(req: IncomingMessage, nativeOrigin?: string) {
    if (!req.headers.authorization?.startsWith('Bearer ')) throw new ApiError('AUTH_REQUIRED', 401)
    const device = store.authenticate(req.headers.authorization.slice(7))
    if (device.browser?.nativeWebOrigin !== nativeOrigin) throw new ApiError('AUTH_INVALID', 401)
    return device
  }
  function cookie(req: IncomingMessage, value: string, age: number): string {
    const name = accountCookieName(req)
    const secure = url.protocol === 'https:' || name.startsWith('__Host-')
    return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${secure ? '; Secure' : ''}`
  }
  const profile = (account: string) => ({ account, profile: { displayName: account }, isAdmin: false })
  function signIn(req: IncomingMessage, res: ServerResponse, account: string, session = issueAccountSession(account)) {
    res.setHeader('Set-Cookie', cookie(req, session.token, 8 * 3600))
    json(res, 200, { ...profile(account), ...session })
  }
  const server = createServer({ requestTimeout: 15000, headersTimeout: 10000 }, (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    void route(req, res).catch(error => {
      if (res.headersSent || res.destroyed) return
      const e = error instanceof ApiError ? error : error instanceof z.ZodError ? new ApiError('INVALID_MESSAGE') : new ApiError('INTERNAL_ERROR', 500)
      if (e.status === 429) res.setHeader('Retry-After', '60')
      json(res, e.status, { error: { code: e.code, message: e.code, requestId: randomUUID(), retryable: e.status === 429 || e.status >= 500 } })
    })
  })
  const logger = new Logger('server', config.logLevel ?? 'info')
  const attentionWebhook = attentionWebhookUrl
    ? new AttentionWebhookDispatcher(attentionWebhookUrl, {
        ...config.attentionWebhookOptions,
        logger: logger.child('attention-webhook'),
      })
    : undefined
  // Normalize at this boundary as well: a programmatic caller may pass NaN,
  // Infinity or a negative value straight through the Config object.
  const timing = normalizeGatewayOptions({
    helloTimeoutMs: config.helloTimeoutMs,
    heartbeatIntervalMs: config.heartbeatIntervalMs,
    heartbeatDisconnectMs: config.heartbeatDisconnectMs,
    forceTerminateGraceMs: config.forceTerminateGraceMs,
  })
  const gateway = new Gateway(server, store, url.origin, {
    ...timing,
    maxFramesPerSec: normalizeMaxFramesPerSec(config.maxFramesPerSec),
    logLevel: config.logLevel,
    logger: logger.child('gateway'),
    turnEnabled: ice.turnUrls.length > 0,
    nativeWebOrigin: nativeWebRequestOrigin,
    onAttentionSignal: attentionWebhook
      ? (hostId, hostName, digest) => attentionWebhook.notify(hostId, hostName, digest)
      : undefined,
    onAttentionClear: attentionWebhook
      ? hostId => attentionWebhook.cancel(hostId)
      : undefined,
  })
  function descriptor(d: ReturnType<Store['get']>) {
    const attentionDigest = gateway.attentionDigest(d.descriptor.deviceId)
    return {
      ...d.descriptor,
      membershipId: `account:${hash(d.account).slice(0, 16)}`,
      online: gateway.peers.has(d.descriptor.deviceId),
      revoked: d.revoked,
      lastSeenAt: d.lastSeenAt,
      ...(d.revokedAt !== undefined ? { revokedAt: d.revokedAt } : {}),
      ...(attentionDigest !== undefined ? { attentionDigest } : {}),
    }
  }
  async function routeNativeWeb(req: IncomingMessage, res: ServerResponse, path: string, origin: string) {
    if (!origin || (req.headers.origin !== undefined && req.headers.origin !== origin)) throw new ApiError('AUTH_INVALID', 403)
    if (req.method === 'GET') {
      const name = path === '/native-web' ? 'native-web.html' : path.slice(1)
      const isWorker = name === 'native-web-sw.js'
      if (name !== 'native-web.html' && !isWorker && !/^assets\/[\w.-]+\.(?:js|css)$/.test(name)) throw new ApiError('METHOD_NOT_FOUND', 404)
      const asset = assets.get(name)
      if (asset === undefined) throw new ApiError('METHOD_NOT_FOUND', 404)
      const contentType = name.endsWith('.html') ? 'text/html' : name.endsWith('.css') ? 'text/css' : 'text/javascript'
      res.setHeader('Content-Type', `${contentType}; charset=utf-8`)
      if (isWorker) res.setHeader('Service-Worker-Allowed', '/')
      res.setHeader('Content-Security-Policy', `default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss://${new URL(origin).host}; frame-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`)
      res.end(name === 'native-web.html' ? asset.toString().replace('__DSH_ACCOUNT_ORIGIN__', url.origin) : asset)
      return
    }
    if (req.headers.origin !== origin) throw new ApiError('AUTH_INVALID', 403)
    if (req.method === 'POST' && path === '/api/v1/native-web/redeem') {
      rate(`native-web:${clientAddress(req, trustedProxyIps)}`, 30)
      const { ticket, device } = nativeWebRedeemRequest.parse(await body(req))
      const ticketHash = hash(ticket)
      const grant = nativeWebTickets.get(ticketHash)
      if (!grant || grant.origin !== origin) throw new ApiError('AUTH_INVALID', 401)
      nativeWebTickets.delete(ticketHash)
      const session = sessions.get(grant.sessionKey)
      const now = Date.now()
      if (!session || grant.expiresAt <= now || session.expiresAt <= now) throw new ApiError('AUTH_INVALID', 401)
      json(res, 200, store.registerBrowserClient(device, grant.hostId, grant.sessionKey, session.expiresAt, session.account, origin))
      return
    }
    if (req.method === 'DELETE' && path === '/api/v1/devices/self') {
      store.removeBrowserClient(deviceAuth(req, origin).descriptor.deviceId)
      json(res, 200, { status: 'revoked' })
      return
    }
    throw new ApiError('METHOD_NOT_FOUND', 404)
  }
  async function route(req: IncomingMessage, res: ServerResponse) {
    const requestUrl = new URL(req.url ?? '/', url)
    const path = requestUrl.pathname
    const method = req.method
    const nativeOrigin = nativeWebRequestOrigin(req)
    if (nativeOrigin !== undefined) return routeNativeWeb(req, res, path, nativeOrigin)
    if (req.headers.origin && req.headers.origin !== url.origin) throw new ApiError('AUTH_INVALID', 403)
    const staticAsset = path.startsWith('/assets/') || ['/icon.png', '/brand-whale.webp', '/landing-atmosphere.webp'].includes(path)
    // SPA fallback: any GET that is not API / WebSocket / health-check returns index.html.
    // Without this, refreshing a client route such as /app/remote hits the unknown-method branch and yields METHOD_NOT_FOUND.
    const spaRoute = method === 'GET' && !staticAsset && !path.startsWith('/api/') && !path.startsWith('/ws/') && !['/health', '/healthz', '/ready'].includes(path)
    const pageNavigation = spaRoute && req.headers['sec-fetch-mode'] === 'navigate' && req.headers['sec-fetch-dest'] === 'document'
    if (req.headers['sec-fetch-site'] === 'cross-site' && !pageNavigation) throw new ApiError('AUTH_INVALID', 403)
    if (method === 'GET' && (spaRoute || staticAsset)) {
      const name = staticAsset ? path.slice(1) : 'index.html'
      const asset = assets.get(name)
      if (!asset) throw new ApiError('METHOD_NOT_FOUND', 404)
      const contentType = name.endsWith('.js') ? 'text/javascript; charset=utf-8' : name.endsWith('.css') ? 'text/css; charset=utf-8' : name.endsWith('.png') ? 'image/png' : name.endsWith('.webp') ? 'image/webp' : 'text/html; charset=utf-8'
      if (!staticAsset) res.setHeader('Cache-Control', 'no-cache')
      res.setHeader('Content-Type', contentType)
      res.end(asset); return
    }
    if (method === 'GET' && (path === '/health' || path === '/healthz' || path === '/ready')) { json(res, 200, { status: 'ok' }); return }
    const client = clientAddress(req, trustedProxyIps)
    rate(`api:${client}`, 240)
    if (method === 'POST' && path === '/api/v1/auth/login') {
      rate(`login:${client}`, 20)
      const { email, password } = loginSchema.parse(await body(req))
      const account = await store.verifyAccount(email, password)
      if (account === undefined) throw new ApiError('AUTH_INVALID', 401)
      signIn(req, res, account); return
    }
    if (method === 'GET' && path === '/api/v1/auth/registration') {
      json(res, 200, { enabled: config.allowRegistration === true }); return
    }
    if (method === 'POST' && path === '/api/v1/auth/register') {
      if (config.allowRegistration !== true) throw new ApiError('REGISTRATION_DISABLED', 403)
      rate(`registration:${client}`, 5)
      const { email, password } = registrationSchema.parse(await body(req))
      const account = email.toLowerCase()
      const session = issueAccountSession(account)
      try { await store.registerAccount(account, password) }
      catch (error) { sessions.delete(hash(session.token)); throw error }
      signIn(req, res, account, session); return
    }
    if (method === 'GET' && path === '/api/v1/auth/me') {
      json(res, 200, profile(accountAuth(req).account)); return
    }
    if (method === 'POST' && path === '/api/v1/auth/logout') {
      const key = hash(token(req))
      sessions.delete(key)
      store.revokeBrowserSession(key)
      res.setHeader('Set-Cookie', cookie(req, '', 0)); json(res, 200, { status: 'ok' }); return
    }
    if (method === 'POST' && path === '/api/v1/account/native-web-ticket') {
      if (!nativeWeb || url.protocol !== 'https:' || requestOrigin(req) !== url.origin) throw new ApiError('METHOD_NOT_FOUND', 404)
      if (req.headers.origin !== url.origin) throw new ApiError('AUTH_INVALID', 403)
      rate(`native-web-ticket:${client}`, 30)
      const { hostId } = nativeWebTicketRequest.parse(await body(req))
      const { key, account, expiresAt } = accountAuth(req)
      if (store.get(hostId, account).descriptor.role !== 'host') throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const now = Date.now()
      for (const [key, ticket] of nativeWebTickets) if (ticket.expiresAt <= now || !sessions.has(ticket.sessionKey)) nativeWebTickets.delete(key)
      if (nativeWebTickets.size >= MAX_NATIVE_WEB_TICKETS) throw new ApiError('RATE_LIMITED', 429)
      const ticket = secret()
      const origin = `https://${randomBytes(16).toString('hex')}.${nativeWeb.host}`
      nativeWebTickets.set(hash(ticket), { hostId, sessionKey: key, origin, expiresAt: Math.min(expiresAt, now + NATIVE_WEB_TICKET_LIFETIME_MS) })
      json(res, 200, { launchUrl: `${origin}/native-web`, ticket }); return
    }
    if (method === 'POST' && path === '/api/v1/account/browser-client') {
      accountAuth(req)
      const { hostId, device } = browserClientSchema.parse(await body(req))
      const { key, expiresAt, account } = accountAuth(req)
      json(res, 200, store.registerBrowserClient(device, hostId, key, expiresAt, account)); return
    }
    if (method === 'GET' && path === '/api/v1/account/devices') {
      const { account } = accountAuth(req)
      // The default stays "active" so no existing client starts seeing tombstones.
      const status = requestUrl.searchParams.get('status') ?? 'active'
      if (status !== 'active' && status !== 'revoked' && status !== 'all') throw new ApiError('INVALID_MESSAGE')
      const all = store.listAll(account)
      const active = all.filter(d => !d.revoked)
      const revoked = all.filter(d => d.revoked)
      const items = status === 'active' ? active : status === 'revoked' ? revoked : all
      const groupIds = new Map<string, string>()
      for (const [groupId, members] of store.deviceGroups(account)) {
        for (const member of members) groupIds.set(member.descriptor.deviceId, groupId)
      }
      json(res, 200, {
        items: items.map(record => ({
          ...descriptor(record), groupId: groupIds.get(record.descriptor.deviceId),
        })),
        serverUrl: url.origin,
        transport: 'webrtc',
        ...(nativeWeb && url.protocol === 'https:' && requestOrigin(req) === url.origin ? { nativeWebAvailable: true } : {}),
        counts: { active: active.length, revoked: revoked.length },
      }); return
    }
    // Self-service QR sign-in reuses the OAuth QR contract the plugin already
    // implements, so `client.account.qr.start/poll` works without client changes:
    // the device starts a session, an already signed-in browser approves it, and
    // the device then polls out an account session token.
    if (method === 'GET' && path === '/api/v1/auth/oauth/providers') {
      json(res, 200, {
        items: [{
          id: 'selfhost',
          displayName: '扫码登录',
          startUrl: '/api/v1/auth/oauth/start',
          qrStartUrl: '/api/v1/auth/oauth/qr/start',
        }],
        capabilities: {},
      }); return
    }
    if (method === 'POST' && path === '/api/v1/auth/oauth/qr/start') {
      rate(`qr:${client}`, 30)
      pruneQrSessions()
      if (qrSessions.size >= 512) throw new ApiError('RATE_LIMITED', 429)
      const qrId = randomBytes(24).toString('hex')
      const expiresIn = 180
      // Publish only a hash of the polling secret in the browser URL.
      const scanId = hash(qrId)
      qrSessions.set(scanId, { expiresAt: Date.now() + expiresIn * 1000 })
      json(res, 200, { qrId, scanUrl: `${qrOrigin(req)}/app/qr/${scanId}`, expiresIn, provider: 'selfhost' }); return
    }
    const qrApproveMatch = /^\/api\/v1\/auth\/oauth\/qr\/([A-Za-z0-9]{16,64})\/approve$/.exec(path)
    if (method === 'POST' && qrApproveMatch) {
      const { account } = accountAuth(req)
      pruneQrSessions()
      const session = qrSessions.get(qrApproveMatch[1]!)
      if (!session) throw new ApiError('QR_EXPIRED', 404)
      if (session.approvedAccount !== undefined) throw new ApiError('QR_ALREADY_APPROVED', 409)
      session.approvedAccount = account
      json(res, 200, { status: 'approved' }); return
    }
    const qrPollMatch = /^\/api\/v1\/auth\/oauth\/qr\/([A-Za-z0-9]{16,64})$/.exec(path)
    if (method === 'GET' && qrPollMatch) {
      rate(`qr-poll:${client}`, 120)
      pruneQrSessions()
      const scanId = hash(qrPollMatch[1]!)
      const session = qrSessions.get(scanId)
      if (!session) { json(res, 200, { status: 'expired' }); return }
      const account = session.approvedAccount
      if (account === undefined) { json(res, 200, { status: 'pending' }); return }
      const { token } = issueAccountSession(account)
      qrSessions.delete(scanId)
      json(res, 200, { status: 'complete', token, account }); return
    }
    const groupMatch = /^\/api\/v1\/account\/device-groups\/([^/]+)$/.exec(path)
    if (method === 'PATCH' && groupMatch) {
      accountAuth(req)
      const { name } = z.object({ name: z.string().trim().min(1).max(80) }).parse(await body(req))
      store.renameGroup(groupMatch[1]!, name, accountAuth(req).account)
      json(res, 200, { name }); return
    }
    const accountDeviceMatch = /^\/api\/v1\/account\/devices\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && accountDeviceMatch) {
      const { account } = accountAuth(req)
      const id = accountDeviceMatch[1]!
      store.revoke(id, account)
      json(res, 200, { status: 'revoked', device: descriptor(store.record(id, account)) }); return
    }
    if (method === 'PATCH' && accountDeviceMatch) {
      accountAuth(req)
      const { name } = z.object({ name: z.string().trim().min(1).max(80) }).parse(await body(req))
      const { account } = accountAuth(req)
      const id = accountDeviceMatch[1]!
      store.rename(id, name, account)
      json(res, 200, descriptor(store.record(id, account))); return
    }
    const purgeMatch = /^\/api\/v1\/account\/devices\/([^/]+)\/purge$/.exec(path)
    if (method === 'DELETE' && purgeMatch) {
      const { account } = accountAuth(req)
      store.purge(purgeMatch[1]!, account)
      json(res, 200, { status: 'deleted' }); return
    }
    const restoreMatch = /^\/api\/v1\/account\/devices\/([^/]+)\/restore$/.exec(path)
    if (method === 'POST' && restoreMatch) {
      const { account } = accountAuth(req)
      const id = restoreMatch[1]!
      store.restore(id, account)
      json(res, 200, descriptor(store.record(id, account))); return
    }
    if (method === 'POST' && (path === '/api/v1/devices/register' || path === '/api/v1/devices/register-owned-role')) {
      const ownedRole = path.endsWith('register-owned-role')
      if (ownedRole) {
        if (deviceAuth(req).browser) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      } else accountAuth(req)
      const { device } = deviceRegistrationRequestSchema.parse(await body(req))
      const source = ownedRole ? deviceAuth(req) : undefined
      if (source?.browser) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      if (source && (source.descriptor.deviceId === device.deviceId || source.descriptor.role === device.role)) throw new ApiError('INVALID_MESSAGE', 409)
      const account = source?.account ?? accountAuth(req).account
      json(res, 200, store.register(device, source, account)); return
    }
    if (method === 'POST' && path === '/api/v1/auth/refresh') {
      const data = deviceRefreshRequestSchema.parse(await body(req))
      json(res, 200, store.refresh(data.deviceId, data.refreshToken)); return
    }
    if (method === 'DELETE' && path === '/api/v1/devices/self') {
      const device = deviceAuth(req)
      if (device.browser) store.removeBrowserClient(device.descriptor.deviceId)
      else store.revoke(device.descriptor.deviceId, device.account)
      json(res, 200, { status: 'revoked' }); return
    }
    if (method === 'GET' && path === '/api/v1/me') { json(res, 200, descriptor(deviceAuth(req))); return }
    if (method === 'GET' && path === '/api/v1/turn/credentials') {
      const source = deviceAuth(req)
      const connectionId = requestUrl.searchParams.get('connection_id') ?? ''
      if (!connectionId || connectionId.length > 128) throw new ApiError('INVALID_MESSAGE')
      if (!gateway.authorizeIce(source.descriptor.deviceId, connectionId)) throw new ApiError('CONNECTION_NOT_FOUND', 404)
      json(res, 200, { iceServers: buildIceServers(ice, source.descriptor.deviceId) }); return
    }
    if (method === 'GET' && path === '/api/v1/devices') {
      const source = deviceAuth(req)
      if (source.descriptor.role !== 'client') throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const items = store.list(source.account).filter(d => d.descriptor.role === 'host'
        && (!source.browser || source.browser.hostId === d.descriptor.deviceId)).map(d => {
        const { identityKey: _key, ...item } = descriptor(d)
        return item
      })
      json(res, 200, { items, nextCursor: null }); return
    }
    const renameMatch = /^\/api\/v1\/devices\/([^/]+)\/name$/.exec(path)
    if (method === 'POST' && renameMatch) {
      accountAuth(req)
      const { name } = z.object({ name: z.string().trim().min(1).max(80) }).parse(await body(req))
      const { account } = accountAuth(req)
      const id = renameMatch[1]!
      store.get(id, account)
      store.rename(id, name, account)
      json(res, 200, descriptor(store.get(id, account))); return
    }
    const match = /^\/api\/v1\/devices\/([^/]+)(\/presence)?$/.exec(path)
    if (method === 'GET' && match) {
      const source = deviceAuth(req), target = store.get(match[1]!, source.account)
      if (source.descriptor.role === target.descriptor.role
        || (source.browser && source.browser.hostId !== target.descriptor.deviceId)
        || (target.browser && target.browser.hostId !== source.descriptor.deviceId)) {
        throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      }
      const d = descriptor(target)
      json(res, 200, match[2]
        ? {
            deviceId: d.deviceId,
            online: d.online,
            lastSeenAt: d.lastSeenAt,
            ...(d.attentionDigest !== undefined ? { attentionDigest: d.attentionDigest } : {}),
          }
        : d); return
    }
    throw new ApiError('METHOD_NOT_FOUND', 404)
  }
  return { server, store, gateway, logger, close: async () => { attentionWebhook?.close(); gateway.close(); server.closeAllConnections(); await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) } }
}
function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(value))
}
