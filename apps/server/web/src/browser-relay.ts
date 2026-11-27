import { ClientSecureTransport, HarnessAlphaClient, RemoteClientCore, probeRemoteHostFeatures, type HarnessClientFrame } from '@dsh-remote/client-core'
import { generateKeyPair } from '@dsh-remote/crypto'
import { RelayTransport } from '@dsh-remote/webrtc'
import { api, RequestError } from './api'

export interface BrowserRegistration {
  host: { deviceId: string; name: string; identityKey: string; clientVersion: string; harnessVersion?: string }
  accessToken: string
}

interface BrowserIdentity { deviceId: string; publicKey: string; privateKey: string }

export function createBrowserRelay(identity: BrowserIdentity, { host, accessToken }: BrowserRegistration) {
  const url = new URL('/ws/v1/connect', window.location.origin)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  const transport = new RelayTransport(url.href, {
    role: 'client',
    deviceId: identity.deviceId,
    targetDeviceId: host.deviceId,
    accessToken,
    capabilities: ['transport.relay', 'harness.api.v1'],
  })
  return new RemoteClientCore(new ClientSecureTransport(transport, identity, {
    deviceId: host.deviceId,
    publicKey: host.identityKey,
  }))
}

export async function releaseBrowserDevice(accessToken: string) {
  await fetch('/api/v1/devices/self', {
    method: 'DELETE', credentials: 'omit', redirect: 'error',
    headers: { Authorization: `Bearer ${accessToken}` },
    keepalive: true, signal: AbortSignal.timeout(5000),
  }).catch(() => undefined)
}

const IDENTITY_KEY = 'dsh.browser-identity'

/**
 * One identity per tab: sessionStorage survives a reload of this tab so a reconnect can reclaim
 * its slot, while two tabs never share a device ID (which would make them replace each other).
 */
function tabIdentity(): BrowserIdentity {
  const stored = sessionStorage.getItem(IDENTITY_KEY)
  if (stored !== null) {
    try {
      const parsed = JSON.parse(stored) as Partial<BrowserIdentity>
      if (typeof parsed.deviceId === 'string' && typeof parsed.publicKey === 'string' && typeof parsed.privateKey === 'string') {
        return parsed as BrowserIdentity
      }
    } catch { /* Regenerate a corrupt entry below. */ }
  }
  const identity: BrowserIdentity = { ...generateKeyPair(), deviceId: crypto.randomUUID() }
  sessionStorage.setItem(IDENTITY_KEY, JSON.stringify(identity))
  return identity
}

export async function connectBrowserHost(hostId: string, signal: AbortSignal, onFrame?: (frame: HarnessClientFrame) => void) {
  if (!window.isSecureContext) {
    throw new Error('中继需要安全上下文：请通过 HTTPS 地址打开此页面，再连接 Host。')
  }
  signal.throwIfAborted()
  const identity = tabIdentity()
  const { host, accessToken } = await api<BrowserRegistration>('/account/browser-client', {
    hostId,
    device: {
      deviceId: identity.deviceId,
      name: 'Web 控制',
      role: 'client',
      platform: 'browser',
      identityKey: identity.publicKey,
      clientVersion: '1.0.0',
    },
  }, 'POST').catch((error: unknown) => {
    if (error instanceof RequestError && error.status === 401) throw error
    if (error instanceof RequestError && (error.status === 404 || error.status === 409)) {
      throw new Error('Host 当前不可用：请确认它已连接到此服务端并保持在线，然后重试。')
    }
    throw error
  })
  const release = () => releaseBrowserDevice(accessToken)
  if (signal.aborted || host.deviceId !== hostId || !host.identityKey) {
    void release()
    signal.throwIfAborted()
    throw new Error('服务端返回的 Host 信息不匹配，已取消连接。')
  }

  const core = createBrowserRelay(identity, { host, accessToken })
  const abort = () => { void core.close().catch(() => undefined) }
  signal.addEventListener('abort', abort, { once: true })
  let harness: HarnessAlphaClient
  try {
    await core.connect()
    const features = await probeRemoteHostFeatures(core, host.clientVersion)
    signal.throwIfAborted()
    harness = new HarnessAlphaClient(core, {
      clientVersion: host.clientVersion,
      harnessVersion: host.harnessVersion,
      sessionFormat: features.sessionFormat,
      capabilities: features.capabilities,
    }, onFrame)
  } catch (error) {
    await core.close().catch(() => undefined)
    void release()
    signal.throwIfAborted()
    throw new Error('无法通过中继建立到 Host 的端到端加密连接。请确认 Host 在线，且插件已启用远程控制。', { cause: error })
  } finally {
    signal.removeEventListener('abort', abort)
  }

  return {
    deviceId: identity.deviceId,
    name: host.name,
    harness,
    onClose: (callback: () => void) => core.onClose(callback),
    close: async () => {
      await harness.close(false).catch(() => undefined)
      await core.close().catch(() => undefined)
      await release()
    },
  }
}
