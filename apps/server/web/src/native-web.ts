import { RemoteTypertGateway, probeRemoteHostFeatures } from '@dsh-remote/client-core'
import { generateKeyPair } from '@dsh-remote/crypto'
import { DSH_WEB_NATIVE_CHUNK_BYTES, dshWebNativeAssetSchema, dshWebNativeBootSchema } from '@dsh-remote/protocol'
import { createBrowserRelay, releaseBrowserDevice, type BrowserRegistration } from './browser-relay'
import { nativeUploadFetch } from './native-web-upload'
import './native-web.css'

const WORKER_PATH = '/native-web-sw.js'
const framePath = `/__dsh_native_${crypto.randomUUID()}.html`
const status = document.querySelector<HTMLElement>('#status')!
const lifetime = new AbortController()

interface ResourceRequest {
  kind: 'dsh-native-resource'
  framePath: string
  clientId: string
  path: string
}

function receiveLaunchTicket(): Promise<string> {
  const accountOrigin = document.querySelector<HTMLMetaElement>('meta[name="dsh-account-origin"]')?.content
  const opener = window.opener as Window | null
  const missing = '请从设备列表重新启动原生 DSH Web。'
  if (!opener || !accountOrigin || !accountOrigin.startsWith('https://')) return Promise.reject(new Error(missing))
  const received = new AbortController()
  const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(12_000)])
  return new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => reject(new Error(missing)), { once: true, signal: received.signal })
    window.addEventListener('message', event => {
      if (event.source !== opener || event.origin !== accountOrigin || event.data?.kind !== 'dsh-native-web-grant') return
      const { ticket } = event.data
      if (typeof ticket !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(ticket)) return
      window.opener = null
      received.abort()
      resolve(ticket)
    }, { signal: AbortSignal.any([signal, received.signal]) })
    opener.postMessage('dsh-native-web-ready', accountOrigin)
  })
}

async function start() {
  if (location.protocol !== 'https:' || !('serviceWorker' in navigator)) {
    throw new Error('浏览器必须支持 HTTPS 和 Service Worker。')
  }
  const ticket = await receiveLaunchTicket()
  const identity = { ...generateKeyPair(), deviceId: crypto.randomUUID() }
  const response = await fetch('/api/v1/native-web/redeem', {
    method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ticket, device: {
      deviceId: identity.deviceId, identityKey: identity.publicKey,
      name: '原生 DSH Web', role: 'client', platform: 'browser', clientVersion: '1.0.0',
    } }),
    signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(10_000)]),
  })
  if (!response.ok) throw new Error('启动票据已失效，或 Host 当前不可用。请从设备列表重新打开。')
  const registration = await response.json() as BrowserRegistration
  const core = createBrowserRelay(identity, registration)
  const gateway = new RemoteTypertGateway(core)
  const frame = document.createElement('iframe')
  frame.title = 'DSH Web'
  frame.referrerPolicy = 'no-referrer'
  frame.sandbox.add('allow-scripts', 'allow-same-origin', 'allow-downloads')
  frame.hidden = true

  const close = () => {
    frame.remove()
    void releaseBrowserDevice(registration.accessToken)
    void core.close().catch(() => undefined)
  }
  lifetime.signal.addEventListener('abort', close, { once: true })
  lifetime.signal.throwIfAborted()
  await core.connect()
  core.onClose(() => {
    if (lifetime.signal.aborted) return
    lifetime.abort()
    status.hidden = false
    status.textContent = '与 Host 的连接已断开。请从设备列表重新打开。'
  })
  const boot = dshWebNativeBootSchema.parse(await core.rpc('dsh.web.native.boot', {}, lifetime.signal))
  const features = await probeRemoteHostFeatures(core, registration.host.clientVersion)
  if (!features.remoteGateway) throw new Error('此 Host 不支持原生 DSH Web。请使用设备列表中的基础控制。')
  const head = /<head(?:\s[^>]*)?>/i.exec(boot.html)
  if (!head || !boot.html.includes('__DSH_BOOT__')) throw new Error('Host 返回的原生 Web 页面无法启动。')
  const injectionAt = head.index + head[0].length
  const html = boot.html.slice(0, injectionAt)
    + '<script>const nativeHooks=parent.__dshNativeTransport(window);window.__DSH_TRANSPORT__=nativeHooks.transport;window.__DSH_FILE_UPLOAD__=nativeHooks.fileUpload</script>'
    + boot.html.slice(injectionAt)

  // The Host's browser connection and assets are bound to this launch origin and frame.
  // Keep the bearer and keys in this module, outside the object given to the stock shell.
  const transport = Object.freeze({ rpc: Object.freeze({
    async call(channel: string, endpoint: string, payload: unknown, signal?: AbortSignal) {
      if (channel !== '/api') return { ok: false, error: { code: 'gateway/not-found', message: 'Unsupported RPC channel.', details: {} } }
      try {
        return await gateway.dispatch(endpoint, payload, signal)
      } catch (error) {
        return { ok: false, error: gateway.failure(error) }
      }
    },
    async *open(channel: string, endpoint: string, payload: unknown, signal: AbortSignal, uplink?: AsyncIterable<unknown>) {
      if (channel !== '/api' || uplink !== undefined) throw new Error('Unsupported remote stream.')
      const stream = await gateway.open(endpoint, payload, signal)
      yield* stream
    },
  }) })
  const hooks = Object.freeze({ transport, fileUpload: Object.freeze({ fetch: nativeUploadFetch(gateway, lifetime.signal) }) })
  Object.defineProperty(window, '__dshNativeTransport', { value: (caller: Window) => {
    if (lifetime.signal.aborted || caller !== frame.contentWindow || caller.location.pathname !== framePath) {
      throw new Error('DSH Web frame is unavailable.')
    }
    clearTimeout(bootDeadline)
    status.hidden = true
    frame.hidden = false
    return hooks
  } })

  async function readAsset(path: string) {
    const first = dshWebNativeAssetSchema.parse(await core.rpc('dsh.web.native.asset', { path }, lifetime.signal))
    const bytes = new Uint8Array(first.size)
    for (let offset = 0; ; offset += DSH_WEB_NATIVE_CHUNK_BYTES) {
      const chunk = offset === 0 ? first : dshWebNativeAssetSchema.parse(await core.rpc(
        'dsh.web.native.asset', { path, offset, revision: first.revision }, lifetime.signal,
      ))
      const decoded = atob(chunk.base64)
      if (chunk.size !== first.size || chunk.revision !== first.revision || chunk.contentType !== first.contentType
        || decoded.length !== Math.min(DSH_WEB_NATIVE_CHUNK_BYTES, first.size - offset)) {
        throw new Error('Inconsistent native asset.')
      }
      for (let i = 0; i < decoded.length; i++) bytes[offset + i] = decoded.charCodeAt(i)
      if (offset + decoded.length === bytes.length) return { contentType: first.contentType, bytes: bytes.buffer }
    }
  }

  let frameClientId: string | undefined
  let activeAssets = 0
  const assetQueue: Array<() => void> = []
  const advanceAssetQueue = () => {
    while (activeAssets < 4 && assetQueue.length > 0) assetQueue.shift()!()
  }
  navigator.serviceWorker.addEventListener('message', (event: MessageEvent<ResourceRequest>) => {
    const request = event.data
    const port = event.ports[0]
    if (!port || !(event.source instanceof ServiceWorker)
      || event.source.scriptURL !== new URL(WORKER_PATH, location.origin).href
      || request?.kind !== 'dsh-native-resource' || request.framePath !== framePath || !request.clientId) {
      port?.close()
      return
    }
    if (request.path === framePath && frameClientId === undefined) {
      frameClientId = request.clientId
      port.postMessage({ html })
      port.close()
      return
    }
    if (request.clientId !== frameClientId || assetQueue.length >= 128) {
      port.postMessage(null)
      port.close()
      return
    }
    assetQueue.push(() => {
      activeAssets++
      void readAsset(request.path).then(asset => port.postMessage(asset, [asset.bytes]), () => port.postMessage(null))
        .finally(() => {
          port.close()
          activeAssets--
          advanceAssetQueue()
        })
    })
    advanceAssetQueue()
  }, { signal: lifetime.signal })

  await navigator.serviceWorker.register(WORKER_PATH, { scope: '/', updateViaCache: 'none' })
  await Promise.race([
    navigator.serviceWorker.ready,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error('Service Worker 启动超时。')), 10_000)),
  ])
  lifetime.signal.throwIfAborted()
  const bootDeadline = setTimeout(() => {
    lifetime.abort()
    status.textContent = '无法加载 Host 的原生 Web 页面。请从设备列表重新打开。'
  }, 15_000)
  lifetime.signal.addEventListener('abort', () => clearTimeout(bootDeadline), { once: true })
  frame.src = framePath
  document.body.append(frame)
}

window.addEventListener('pagehide', () => lifetime.abort(), { once: true })
void start().catch(error => {
  if (lifetime.signal.aborted) return
  lifetime.abort()
  status.textContent = error instanceof Error && /[\u3400-\u9fff]/u.test(error.message)
    ? error.message
    : '无法连接原生 DSH Web。请确认 Host 在线并支持此功能，或使用设备列表中的基础控制。'
})
