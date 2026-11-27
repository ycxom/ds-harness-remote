import { createHash, createHmac, randomBytes, scrypt, scryptSync, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { promisify } from 'node:util'
import { accountDeviceDescriptorSchema, type AccountDeviceDescriptor, type ClientDeviceDescriptor } from '@dsh-remote/protocol'
import { z } from 'zod'

export class ApiError extends Error {
  constructor(readonly code: string, readonly status = 400) { super(code) }
}
export const hash = (value: string): string => createHash('sha256').update(value).digest('hex')
export const secret = (): string => randomBytes(32).toString('base64url')
export const equal = (left: string, right: string): boolean => timingSafeEqual(Buffer.from(hash(left)), Buffer.from(hash(right)))
const tokenSchema = z.object({
  kind: z.enum(['access', 'refresh']), deviceId: z.string(), expires: z.number(), used: z.boolean(),
  recovery: z.object({ nonce: z.string().regex(/^[A-Za-z0-9_-]{43}$/), accessExpires: z.number().int().positive() }).optional(),
})
// `revokedAt` is optional so state.json files written before reversible
// revocation stay readable; a revoked record without it simply has no timestamp.
const savedDeviceSchema = z.object({
  descriptor: accountDeviceDescriptorSchema,
  revoked: z.boolean(),
  revokedAt: z.number().optional(),
  lastSeenAt: z.number(),
  groupId: z.string().optional(),
  nameOverride: z.string().optional(),
})
const accountCredentialsSchema = z.object({ salt: z.string(), verifier: z.string() })
const MAX_REGISTERED_ACCOUNTS = 256
const accountEmail = z.email().max(254)
const normalizedAccountEmail = accountEmail.refine(email => email === email.toLowerCase())
const stateFields = {
  account: z.string(),
  ...accountCredentialsSchema.shape,
  tokens: z.record(z.string(), tokenSchema),
}
const legacyStateSchema = z.object({
  ...stateFields,
  version: z.literal(1),
  devices: z.record(z.string(), savedDeviceSchema),
})
const ownedDeviceSchema = savedDeviceSchema.extend({ account: z.string() })
const stateSchema = z.object({
  ...stateFields,
  version: z.literal(2),
  accounts: z.record(normalizedAccountEmail, accountCredentialsSchema),
  devices: z.record(z.string(), ownedDeviceSchema),
}).refine(state => Object.keys(state.accounts).length <= MAX_REGISTERED_ACCOUNTS &&
  !Object.hasOwn(state.accounts, state.account.toLowerCase()) &&
  Object.entries(state.devices).every(([id, device]) => id === device.descriptor.deviceId &&
    (device.account === state.account || Object.hasOwn(state.accounts, device.account))))

export type SavedDevice = z.infer<typeof ownedDeviceSchema>
type SavedToken = z.infer<typeof tokenSchema>
type BrowserDevice = SavedDevice & {
  browser: { hostId: string; sessionId: string; tokenHash: string; expiresAt: number; nativeWebOrigin?: string }
}
export type ActiveDevice = SavedDevice & { browser?: BrowserDevice['browser'] }
const deriveVerifier = promisify(scrypt)
const accountPassword = z.string().min(12).max(128)
const MAX_BROWSER_CLIENTS = 256
const MAX_BROWSER_CLIENTS_PER_SESSION = 16

// Domain-separated HMACs keyed by the presented bearer, NOT its stored digest.
// The nonce alone cannot recover credentials from a copy of state.json.
function successor(token: string, nonce: string, deviceId: string) {
  const derive = (kind: string) => createHmac('sha256', token)
    .update(JSON.stringify(['ds-harness-remote/refresh/v1', deviceId, nonce, kind])).digest('base64url')
  return { accessToken: derive('access'), refreshToken: derive('refresh') }
}

/** Single-process store. Only token digests and public identities reach disk. */
export class Store {
  private state: z.infer<typeof stateSchema>
  private readonly browserClients = new Map<string, BrowserDevice>()
  private readonly browserTokens = new Map<string, string>()
  onInvalidate: (id: string) => void = () => {}
  constructor(private readonly file: string, readonly account: string, password: string) {
    let previous: z.infer<typeof stateSchema> | undefined
    if (existsSync(file)) {
      const saved = JSON.parse(readFileSync(file, 'utf8'))
      if (saved?.version === 1) {
        const legacy = legacyStateSchema.parse(saved)
        const devices = Object.fromEntries(Object.entries(legacy.devices).map(([id, device]) => [id, { ...device, account: legacy.account }]))
        previous = stateSchema.parse({ ...legacy, version: 2, devices, accounts: {} })
      } else {
        previous = stateSchema.parse(saved)
      }
    }
    const salt = previous?.salt ?? secret()
    const verifier = scryptSync(password, salt, 32).toString('hex')
    this.state = previous ?? { version: 2, account, salt, verifier, accounts: {}, devices: {}, tokens: {} }
    if (Object.hasOwn(this.state.accounts, account.toLowerCase())) throw new Error('DSH_SERVER_ACCOUNT conflicts with a registered account.')
    if (this.state.account !== account || !equal(this.state.verifier, verifier)) {
      const registeredDevices = Object.entries(this.state.devices).filter(([, device]) => device.account !== this.state.account)
      const retainedDevices = Object.fromEntries(registeredDevices)
      this.state.tokens = Object.fromEntries(Object.entries(this.state.tokens).filter(([, token]) => Object.hasOwn(retainedDevices, token.deviceId)))
      if (this.state.account !== account) this.state.devices = retainedDevices
    }
    Object.assign(this.state, { account, verifier })
    this.save()
  }
  async registerAccount(account: string, password: string): Promise<string> {
    const normalized = account.trim().toLowerCase()
    if (!accountEmail.safeParse(normalized).success || !accountPassword.safeParse(password).success) throw new ApiError('INVALID_MESSAGE')
    const salt = secret()
    const verifier = (await deriveVerifier(password, salt, 32) as Buffer).toString('hex')
    if (normalized === this.account.toLowerCase() || Object.hasOwn(this.state.accounts, normalized)) throw new ApiError('ACCOUNT_EXISTS', 409)
    if (Object.keys(this.state.accounts).length >= MAX_REGISTERED_ACCOUNTS) throw new ApiError('RATE_LIMITED', 429)
    this.state.accounts[normalized] = { salt, verifier }
    try { this.save() } catch (error) { delete this.state.accounts[normalized]; throw error }
    return normalized
  }
  async verifyAccount(account: string, password: string): Promise<string | undefined> {
    const trimmed = account.trim()
    const bootstrap = trimmed === this.account
    const normalized = trimmed.toLowerCase()
    const registered = Object.hasOwn(this.state.accounts, normalized) ? this.state.accounts[normalized] : undefined
    const credentials = registered ?? this.state
    const verifier = (await deriveVerifier(password, credentials.salt, 32) as Buffer).toString('hex')
    if (!equal(verifier, credentials.verifier)) return undefined
    if (bootstrap) return this.account
    return registered ? normalized : undefined
  }
  private save(): void {
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 })
    const tmp = `${this.file}.tmp`
    writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 })
    renameSync(tmp, this.file)
  }
  /** Raw record lookup, including revoked tombstones. Only management paths use it. */
  record(id: string, account = this.account): SavedDevice {
    const d = Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
    if (!d || d.account !== account) throw new ApiError('DEVICE_NOT_FOUND', 404)
    return d
  }
  /**
   * A device that presents credentials must never see a revoked record, so this
   * stays strict: the gateway handshake, presence, and ICE authorization all
   * depend on revoked identities being unreachable.
   */
  get(id: string, account = this.account): ActiveDevice {
    const client = this.browserClients.get(id)
    if (client) {
      if (client.account !== account || client.browser.expiresAt <= Date.now()) throw new ApiError('DEVICE_NOT_FOUND', 404)
      return client
    }
    const d = this.record(id, account)
    if (d.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    return d
  }
  /** Active records only: device discovery must not advertise revoked Hosts. */
  list(account = this.account): SavedDevice[] { return this.listAll(account).filter(d => !d.revoked) }
  /** Every record, including revoked tombstones, for the account management view. */
  listAll(account = this.account): SavedDevice[] { return Object.values(this.state.devices).filter(d => d.account === account) }
  deviceGroups(account = this.account): Map<string, SavedDevice[]> {
    const groups = new Map<string, SavedDevice[]>()
    const legacy = new Map<string, SavedDevice[]>()
    for (const record of this.listAll(account)) {
      const { name, platform } = record.descriptor
      const key = record.groupId ?? JSON.stringify([name, platform])
      const index = record.groupId ? groups : legacy
      const members = index.get(key) ?? []
      members.push(record)
      index.set(key, members)
    }
    for (const members of legacy.values()) {
      const [first, second] = members
      // Older records have no explicit link. Only pair an unambiguous Host and client.
      if (members.length === 2 && first!.descriptor.role !== second!.descriptor.role) {
        const host = first!.descriptor.role === 'host' ? first! : second!
        groups.set(host.descriptor.deviceId, members)
      } else {
        for (const member of members) groups.set(member.descriptor.deviceId, [member])
      }
    }
    return groups
  }
  renameGroup(id: string, name: string, account = this.account): void {
    const members = this.deviceGroups(account).get(id)
    if (!members) throw new ApiError('DEVICE_NOT_FOUND', 404)
    const previous = members.map(member => ({ ...member, descriptor: { ...member.descriptor } }))
    for (const member of members) {
      member.groupId = id
      member.nameOverride = name
      member.descriptor.name = name
    }
    try { this.save() } catch (error) {
      for (const record of previous) this.state.devices[record.descriptor.deviceId] = record
      throw error
    }
  }
  registerBrowserClient(descriptor: ClientDeviceDescriptor, hostId: string, sessionId: string, expiresAt: number, account = this.account, nativeWebOrigin?: string) {
    const host = this.get(hostId, account).descriptor
    if (host.role !== 'host') throw new ApiError('MEMBERSHIP_REQUIRED', 403)
    this.pruneBrowserClients()
    const id = descriptor.deviceId
    const existing = this.browserClients.get(id)
    const saved = Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
    if ((existing && existing.account !== account) || (saved && saved.account !== account)) throw new ApiError('DEVICE_NOT_FOUND', 404)
    // A browser identity may reclaim its ephemeral slot with the same key and account.
    if (saved || (existing && existing.descriptor.identityKey !== descriptor.identityKey)) {
      throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
    }
    if (!existing && this.browserClients.size >= MAX_BROWSER_CLIENTS) throw new ApiError('RATE_LIMITED', 429)
    if (existing?.browser.sessionId !== sessionId &&
      [...this.browserClients.values()].filter(client => client.browser.sessionId === sessionId).length >= MAX_BROWSER_CLIENTS_PER_SESSION) {
      throw new ApiError('RATE_LIMITED', 429)
    }
    if (existing) this.removeBrowserClient(id)
    const accessToken = secret()
    const tokenHash = hash(accessToken)
    this.browserClients.set(id, { descriptor, account, revoked: false, lastSeenAt: 0, browser: { hostId, sessionId, tokenHash, expiresAt, nativeWebOrigin } })
    this.browserTokens.set(tokenHash, id)
    const { deviceId, name, identityKey, clientVersion } = host
    return { host: { deviceId, name, identityKey, clientVersion }, accessToken }
  }
  removeBrowserClient(id: string): void {
    const client = this.browserClients.get(id)
    if (!client) return
    this.browserClients.delete(id)
    this.browserTokens.delete(client.browser.tokenHash)
    this.onInvalidate(id)
  }
  revokeBrowserSession(sessionId: string): void {
    for (const [id, client] of this.browserClients) if (client.browser.sessionId === sessionId) this.removeBrowserClient(id)
  }
  pruneBrowserClients(): void {
    const now = Date.now()
    for (const [id, client] of this.browserClients) if (client.browser.expiresAt <= now) this.removeBrowserClient(id)
  }
  register(descriptor: AccountDeviceDescriptor, source?: SavedDevice, account = this.account): ReturnType<Store['issue']> {
    const id = descriptor.deviceId
    if (source) {
      source = this.record(source.descriptor.deviceId, account)
      if (source.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    }
    const browser = this.browserClients.get(id)
    if (browser) {
      if (browser.browser.expiresAt <= Date.now()) this.removeBrowserClient(id)
      else if (browser.account !== account) throw new ApiError('DEVICE_NOT_FOUND', 404)
      else throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
    }
    const old = Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
    if (old && old.account !== account) throw new ApiError('DEVICE_NOT_FOUND', 404)
    if (old?.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    if (old && (old.descriptor.identityKey !== descriptor.identityKey || old.descriptor.role !== descriptor.role)) throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
    if (!old && this.list(account).length >= 256) throw new ApiError('RATE_LIMITED', 429)
    const sourceId = source?.descriptor.deviceId
    const groupId = old?.groupId ?? source?.groupId ?? sourceId
    const nameOverride = old?.nameOverride ?? (source && groupId === (source.groupId ?? sourceId) ? source.nameOverride : undefined)
    const tokens = this.state.tokens
    this.state.tokens = Object.fromEntries(Object.entries(tokens).filter(([, token]) => token.deviceId !== id))
    this.state.devices[id] = {
      descriptor: nameOverride ? { ...descriptor, name: nameOverride } : descriptor,
      account, revoked: false, lastSeenAt: old?.lastSeenAt ?? 0, groupId, nameOverride,
    }
    if (source && sourceId && !source.groupId && groupId === sourceId) this.state.devices[sourceId] = { ...source, groupId }
    let result: ReturnType<Store['issue']>
    try { result = this.issue(id) } catch (error) {
      this.state.tokens = tokens
      if (old) this.state.devices[id] = old
      else delete this.state.devices[id]
      if (source && sourceId) this.state.devices[sourceId] = source
      throw error
    }
    this.onInvalidate(id)
    return result
  }
  private issue(deviceId: string, refreshTokenExpiresAt = Date.now() + 30 * 86400_000, previous?: { token: string; record: SavedToken }) {
    const tokens = { ...this.state.tokens }
    for (const [key, value] of Object.entries(tokens)) if (value.expires <= Date.now()) delete tokens[key]
    if (Object.keys(tokens).length + 2 > 16384) throw new ApiError('RATE_LIMITED', 429)
    const accessTokenExpiresAt = Date.now() + 60 * 60_000
    const nonce = secret()
    const { accessToken, refreshToken } = previous
      ? successor(previous.token, nonce, deviceId)
      : { accessToken: secret(), refreshToken: secret() }
    if (previous) tokens[hash(previous.token)] = {
      ...previous.record, used: true, recovery: { nonce, accessExpires: accessTokenExpiresAt },
    }
    tokens[hash(accessToken)] = { kind: 'access', deviceId, expires: accessTokenExpiresAt, used: false }
    tokens[hash(refreshToken)] = { kind: 'refresh', deviceId, expires: refreshTokenExpiresAt, used: false }
    const before = this.state.tokens
    this.state.tokens = tokens
    // Commit consumption, recovery metadata and the successor together. A failed
    // write must leave the previous token usable both in memory and after restart.
    try { this.save() } catch (error) { this.state.tokens = before; throw error }
    return { accessToken, refreshToken, accessTokenExpiresAt, refreshTokenExpiresAt }
  }
  authenticate(token: string): ActiveDevice {
    const tokenHash = hash(token)
    const browserId = this.browserTokens.get(tokenHash)
    if (browserId) {
      const client = this.browserClients.get(browserId)!
      if (client.browser.expiresAt <= Date.now()) {
        this.removeBrowserClient(browserId)
        throw new ApiError('TOKEN_EXPIRED', 401)
      }
      return client
    }
    const record = this.state.tokens[tokenHash]
    if (!record || record.kind !== 'access') throw new ApiError('AUTH_INVALID', 401)
    if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
    const device = this.state.devices[record.deviceId]
    if (!device) throw new ApiError('AUTH_INVALID', 401)
    return this.get(record.deviceId, device.account)
  }
  refresh(deviceId: string, token: string) {
    const record = this.state.tokens[hash(token)]
    if (!record || record.kind !== 'refresh' || record.deviceId !== deviceId) throw new ApiError('AUTH_INVALID', 401)
    const device = this.state.devices[deviceId]
    if (!device) throw new ApiError('AUTH_INVALID', 401)
    this.get(deviceId, device.account)
    if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
    if (!record.used) return this.issue(deviceId, record.expires, { token, record })
    // Legacy consumed tokens have no recovery record. Reject them without
    // invalidating credentials that may already be in use by this device.
    if (!record.recovery) throw new ApiError('AUTH_INVALID', 401)
    const pair = successor(token, record.recovery.nonce, deviceId)
    const next = this.state.tokens[hash(pair.refreshToken)]
    if (!next || next.kind !== 'refresh' || next.deviceId !== deviceId || next.expires !== record.expires) {
      throw new ApiError('INTERNAL_ERROR', 503)
    }
    if (next.used) throw new ApiError('AUTH_INVALID', 401)
    const access = this.state.tokens[hash(pair.accessToken)]
    if (access ? access.kind !== 'access' || access.deviceId !== deviceId || access.expires !== record.recovery.accessExpires
      : record.recovery.accessExpires > Date.now()) throw new ApiError('INTERNAL_ERROR', 503)
    // Return the original expiry, including an expired access bearer. The
    // recovered, still-valid refresh token can then rotate normally.
    return { ...pair, accessTokenExpiresAt: record.recovery.accessExpires, refreshTokenExpiresAt: next.expires }
  }
  /** Revoke credentials and retain a device tombstone for account management. */
  revoke(id: string, account = this.account): void {
    const d = this.record(id, account)
    if (d.revoked) return
    const tokens = this.state.tokens
    // Only a matching refresh digest may reveal that this device was revoked.
    // Restore and purge remove those digests before this ID can be used again.
    this.state.tokens = Object.fromEntries(Object.entries(tokens).filter(([, token]) => token.deviceId !== id || token.kind === 'refresh'))
    this.state.devices[id] = { ...d, revoked: true, revokedAt: Date.now() }
    try { this.save() } catch (error) {
      this.state.tokens = tokens
      this.state.devices[id] = d
      throw error
    }
    if (d.descriptor.role === 'host') {
      for (const [clientId, client] of this.browserClients) {
        if (client.browser.hostId === id) this.removeBrowserClient(clientId)
      }
    }
    this.onInvalidate(id)
  }
  purge(id: string, account = this.account): void {
    const record = this.record(id, account)
    if (!record.revoked) throw new ApiError('DEVICE_NOT_REVOKED', 409)
    const tokens = this.state.tokens
    this.state.tokens = Object.fromEntries(Object.entries(tokens).filter(([, token]) => token.deviceId !== id))
    delete this.state.devices[id]
    try { this.save() } catch (error) {
      this.state.tokens = tokens
      this.state.devices[id] = record
      throw error
    }
    this.onInvalidate(id)
  }
  /** Restore a revoked device. Its identity stays pinned; it may register again. */
  restore(id: string, account = this.account): void {
    const d = this.record(id, account)
    if (!d.revoked) return
    const tokens = this.state.tokens
    this.state.tokens = Object.fromEntries(Object.entries(tokens).filter(([, token]) => token.deviceId !== id))
    const restored = { ...d, revoked: false }
    delete restored.revokedAt
    this.state.devices[id] = restored
    try { this.save() } catch (error) {
      this.state.tokens = tokens
      this.state.devices[id] = d
      throw error
    }
  }
  rename(id: string, name: string, account = this.account): void {
    // Management rename also works on revoked tombstones, so an account owner can
    // relabel a device before restoring it.
    this.record(id, account).descriptor.name = name
    this.save()
  }
  touch(id: string, clientVersion?: string, harnessVersion?: string, account = this.account): void {
    const d = this.get(id, account)
    d.lastSeenAt = Date.now()
    if (clientVersion) d.descriptor.clientVersion = clientVersion.slice(0, 64)
    if (d.descriptor.role === 'host' && harnessVersion) d.descriptor.harnessVersion = harnessVersion.slice(0, 64)
    if (!d.browser) this.save()
  }
}
