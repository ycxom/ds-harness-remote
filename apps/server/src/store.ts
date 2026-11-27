import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { accountDeviceDescriptorSchema, type AccountDeviceDescriptor } from '@dsh-remote/protocol'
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
  webControlUrl: z.string().optional(),
})
const stateSchema = z.object({ version: z.literal(1), account: z.string(), salt: z.string(), verifier: z.string(), devices: z.record(z.string(), savedDeviceSchema), tokens: z.record(z.string(), tokenSchema) })
type SavedDevice = z.infer<typeof savedDeviceSchema>
type SavedToken = z.infer<typeof tokenSchema>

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
  onInvalidate: (id: string) => void = () => {}
  constructor(private readonly file: string, readonly account: string, password: string) {
    const previous = existsSync(file) ? stateSchema.parse(JSON.parse(readFileSync(file, 'utf8'))) : undefined
    const salt = previous?.salt ?? secret()
    const verifier = scryptSync(password, salt, 32).toString('hex')
    this.state = previous ?? { version: 1, account, salt, verifier, devices: {}, tokens: {} }
    if (this.state.account !== account) this.state.devices = {}
    if (this.state.account !== account || !equal(this.state.verifier, verifier)) this.state.tokens = {}
    Object.assign(this.state, { account, verifier })
    this.save()
  }
  private save(): void {
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 })
    const tmp = `${this.file}.tmp`
    writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 })
    renameSync(tmp, this.file)
  }
  /** Raw record lookup, including revoked tombstones. Only management paths use it. */
  record(id: string): SavedDevice {
    const d = Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
    if (!d) throw new ApiError('DEVICE_NOT_FOUND', 404)
    return d
  }
  /**
   * A device that presents credentials must never see a revoked record, so this
   * stays strict: the gateway handshake, presence, and ICE authorization all
   * depend on revoked identities being unreachable.
   */
  get(id: string): SavedDevice {
    const d = this.record(id)
    if (d.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    return d
  }
  /** Active records only: device discovery must not advertise revoked Hosts. */
  list(): SavedDevice[] { return Object.values(this.state.devices).filter(d => !d.revoked) }
  /** Every record, including revoked tombstones, for the account management view. */
  listAll(): SavedDevice[] { return Object.values(this.state.devices) }
  deviceGroups(): Map<string, SavedDevice[]> {
    const groups = new Map<string, SavedDevice[]>()
    const legacy = new Map<string, SavedDevice[]>()
    for (const record of this.listAll()) {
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
  renameGroup(id: string, name: string): void {
    const members = this.deviceGroups().get(id)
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
  register(descriptor: AccountDeviceDescriptor, source?: SavedDevice): ReturnType<Store['issue']> {
    const old = this.state.devices[descriptor.deviceId]
    if (old?.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    if (old && (old.descriptor.identityKey !== descriptor.identityKey || old.descriptor.role !== descriptor.role)) throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
    if (!old && this.list().length >= 256) throw new ApiError('RATE_LIMITED', 429)
    const id = descriptor.deviceId
    const sourceId = source?.descriptor.deviceId
    const groupId = old?.groupId ?? source?.groupId ?? sourceId
    const nameOverride = old?.nameOverride ?? (source && groupId === (source.groupId ?? sourceId) ? source.nameOverride : undefined)
    const tokens = this.state.tokens
    this.state.tokens = Object.fromEntries(Object.entries(tokens).filter(([, token]) => token.deviceId !== id))
    this.state.devices[id] = {
      descriptor: nameOverride ? { ...descriptor, name: nameOverride } : descriptor,
      revoked: false, lastSeenAt: old?.lastSeenAt ?? 0, groupId, nameOverride,
      webControlUrl: old?.webControlUrl,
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
  authenticate(token: string): SavedDevice {
    const record = this.state.tokens[hash(token)]
    if (!record || record.kind !== 'access') throw new ApiError('AUTH_INVALID', 401)
    if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
    return this.get(record.deviceId)
  }
  refresh(deviceId: string, token: string) {
    if (!Object.hasOwn(this.state.devices, deviceId)) throw new ApiError('AUTH_INVALID', 401)
    this.get(deviceId)
    const record = this.state.tokens[hash(token)]
    if (!record || record.kind !== 'refresh' || record.deviceId !== deviceId) throw new ApiError('AUTH_INVALID', 401)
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
  invalidate(deviceId: string): void {
    for (const [key, value] of Object.entries(this.state.tokens)) if (value.deviceId === deviceId) delete this.state.tokens[key]
    this.onInvalidate(deviceId)
    this.save()
  }
  /**
   * Revocation is reversible: it clears credentials and marks a tombstone so the
   * device cannot use its old tokens, but the record stays visible so an account
   * owner can restore it. Repeating it keeps the original `revokedAt`.
   */
  revoke(id: string): void {
    const d = this.record(id)
    if (!d.revoked) { d.revoked = true; d.revokedAt = Date.now() }
    this.invalidate(id)
  }
  purge(id: string): void {
    const record = this.record(id)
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
  restore(id: string): void {
    const d = this.record(id)
    if (d.revoked) { d.revoked = false; delete d.revokedAt; this.save() }
  }
  setWebControlUrl(id: string, url: string | null): void {
    const device = this.get(id)
    if (device.descriptor.role !== 'host') throw new ApiError('INVALID_MESSAGE')
    const previous = device.webControlUrl
    device.webControlUrl = url ?? undefined
    try { this.save() } catch (error) {
      device.webControlUrl = previous
      throw error
    }
  }
  rename(id: string, name: string): void {
    // Management rename also works on revoked tombstones, so an account owner can
    // relabel a device before restoring it.
    this.record(id).descriptor.name = name
    this.save()
  }
  touch(id: string, clientVersion?: string, harnessVersion?: string): void {
    const d = this.get(id)
    d.lastSeenAt = Date.now()
    if (clientVersion) d.descriptor.clientVersion = clientVersion.slice(0, 64)
    if (d.descriptor.role === 'host' && harnessVersion) d.descriptor.harnessVersion = harnessVersion.slice(0, 64)
    this.save()
  }
}
