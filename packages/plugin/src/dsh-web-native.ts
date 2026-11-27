import { createHmac, randomBytes, type Hmac } from 'node:crypto'
import {
  DSH_WEB_NATIVE_CHUNK_BYTES,
  DSH_WEB_NATIVE_MAX_ASSET_BYTES,
  dshWebNativeAssetRequestSchema,
} from '@dsh-remote/protocol'
import { RpcError } from './safe-error.js'

const RESOURCE_ORIGIN = 'https://dsh-native.invalid'
const MAX_IN_FLIGHT = 8
const ROOT_ASSETS = new Set([
  '/manifest.webmanifest', '/favicon.svg', '/favicon-dark.svg', '/apple-touch-icon.png',
  '/icon-192.png', '/icon-512.png', '/icon-maskable-512.png',
])

export interface DshWebNativeResources {
  collectIndexInjections(peer: unknown): unknown
  readResource(request: Request, peer: unknown): Promise<Response>
}

function resourcePath(path: string): string {
  const separator = path.indexOf('?')
  const pathname = separator === -1 ? path : path.slice(0, separator)
  const invalid = () => new RpcError('INVALID_PARAMS', 'Invalid native DSH Web asset path.')
  if (!pathname.startsWith('/') || /[\u0000-\u0020\u007f\\#]/u.test(path)) throw invalid()

  let decoded: string
  try {
    decoded = decodeURIComponent(path)
    for (const segment of pathname.slice(1).split('/')) {
      const name = decodeURIComponent(segment)
      if ((!name && !(pathname === '/plugins/' && path.startsWith('/plugins/??')))
        || /[\u0000-\u001f\u007f/\\:%?#<>|*"]/u.test(name) || /[. ]$/u.test(name)
        || /^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\.|$)/iu.test(name)) throw invalid()
    }
  } catch {
    throw invalid()
  }
  if (/\.map(?:$|[?&,])/iu.test(decoded)) throw invalid()
  if (!(ROOT_ASSETS.has(pathname) || pathname.startsWith('/assets/') || pathname.startsWith('/plugins/'))) throw invalid()
  return path
}

async function readBody(
  response: Response, offset: number, limit: number, signal: AbortSignal, digest?: Hmac,
): Promise<{ bytes: Buffer; size: number }> {
  if (!response.body) return { bytes: Buffer.alloc(0), size: 0 }
  const reader = response.body.getReader()
  const cancel = () => { void reader.cancel().catch(() => undefined) }
  signal.addEventListener('abort', cancel, { once: true })
  try {
    const chunks: Uint8Array[] = []
    let size = 0
    for (;;) {
      signal.throwIfAborted()
      const next = await reader.read()
      signal.throwIfAborted()
      if (next.done) break
      const end = size + next.value.byteLength
      if (end > limit) throw new RpcError('PAYLOAD_TOO_LARGE', 'This native DSH Web resource exceeds the size limit.')
      digest?.update(next.value)
      const from = Math.max(0, offset - size)
      const to = Math.min(next.value.byteLength, offset + DSH_WEB_NATIVE_CHUNK_BYTES - size)
      if (from < to) chunks.push(Buffer.from(next.value.subarray(from, to)))
      size = end
    }
    return { bytes: Buffer.concat(chunks), size }
  } finally {
    signal.removeEventListener('abort', cancel)
    cancel()
  }
}

export class DshWebNativePeer {
  private readonly lifetime = new AbortController()
  private readonly revisionKey = randomBytes(32)
  private active = 0

  constructor(
    private readonly peer: unknown,
    private readonly resolve: () => DshWebNativeResources | undefined,
    private readonly harnessVersion: () => string | undefined,
  ) {}

  available(): boolean {
    const resources = this.resolve()
    return !this.lifetime.signal.aborted && this.peer != null
      && typeof resources?.collectIndexInjections === 'function' && typeof resources.readResource === 'function'
  }

  dispose(): void {
    this.lifetime.abort()
  }

  async boot(): Promise<{ html: string; harnessVersion?: string }> {
    const { bytes } = await this.read('/', DSH_WEB_NATIVE_CHUNK_BYTES, true)
    const html = bytes.toString('utf8')
    if (!html.includes('__DSH_BOOT__')) throw new RpcError('FEATURE_NOT_SUPPORTED', 'The native DSH Web boot graph is unavailable.')
    const harnessVersion = this.harnessVersion()
    return { html, ...(harnessVersion === undefined ? {} : { harnessVersion }) }
  }

  async asset(params: unknown): Promise<{ contentType: string; base64: string; size: number; revision: string }> {
    const { path, offset = 0, revision } = dshWebNativeAssetRequestSchema.parse(params)
    if (offset % DSH_WEB_NATIVE_CHUNK_BYTES !== 0) throw new RpcError('INVALID_PARAMS', 'Invalid native DSH Web asset offset.')
    // Re-read through the framework for each chunk and retain only the range being sent.
    const digest = createHmac('sha256', this.revisionKey).update(path).update('\0')
    const { bytes, contentType, size } = await this.read(resourcePath(path), DSH_WEB_NATIVE_MAX_ASSET_BYTES, false, offset, digest)
    const currentRevision = digest.digest().subarray(0, 16).toString('base64url')
    if (offset > 0 && (revision !== currentRevision || offset >= size)) {
      throw new RpcError('INVALID_PARAMS', 'Invalid native DSH Web asset continuation.')
    }
    return { contentType, base64: bytes.toString('base64'), size, revision: currentRevision }
  }

  private async read(
    path: string, limit: number, index: boolean, offset = 0, digest?: Hmac,
  ): Promise<{ bytes: Buffer; contentType: string; size: number }> {
    const resources = this.resolve()
    if (this.lifetime.signal.aborted || this.peer == null
      || typeof resources?.collectIndexInjections !== 'function' || typeof resources.readResource !== 'function') {
      throw new RpcError('FEATURE_NOT_SUPPORTED', 'Native DSH Web is unavailable.')
    }
    if (this.active >= MAX_IN_FLIGHT) throw new RpcError('RATE_LIMITED', 'Too many native DSH Web resource requests.', undefined, true)
    this.active++
    const signal = AbortSignal.any([this.lifetime.signal, AbortSignal.timeout(15_000)])
    try {
      // The framework's stock index resource renders the peer's injections and HTML transforms.
      // The /plugins resource belongs to the framework's client module registry.
      const request = new Request(RESOURCE_ORIGIN + path, { signal })
      const response = await resources.readResource(request, this.peer)
      const contentType = response.headers.get('content-type') ?? 'application/octet-stream'
      const isHtml = /^(?:text\/html|application\/xhtml\+xml)(?:;|$)/iu.test(contentType)
      if (response.status !== 200 || signal.aborted || contentType.length > 128 || index !== isHtml) {
        void response.body?.cancel().catch(() => undefined)
        signal.throwIfAborted()
        if (response.status === 403) throw new RpcError('FORBIDDEN', 'The native DSH Web resource is forbidden.')
        throw new RpcError('NOT_FOUND', 'The native DSH Web resource is unavailable.')
      }
      digest?.update(contentType).update('\0')
      return { contentType, ...await readBody(response, offset, limit, signal, digest) }
    } finally {
      this.active--
    }
  }
}
