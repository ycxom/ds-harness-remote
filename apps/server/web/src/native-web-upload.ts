import type { RemoteTypertGateway } from '@dsh-remote/client-core'

const MAX_UPLOAD_BYTES = 192 * 1024 * 1024
const IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif'])

export function nativeUploadFetch(gateway: RemoteTypertGateway, lifetime: AbortSignal) {
  return async (path: string, init: RequestInit & { duplex?: 'half' }): Promise<Response> => {
    const url = new URL(path, location.origin)
    if (url.origin !== location.origin || url.pathname !== '/api/session/uploadFileBinary' || init.method !== 'POST') {
      return new Response(null, { status: 404 })
    }
    const sessionId = url.searchParams.get('sessionId')
    const mediaType = url.searchParams.get('mediaType')
    const name = url.searchParams.get('name')
    if (!sessionId || (mediaType !== null && !IMAGE_TYPES.has(mediaType))) {
      return new Response(null, { status: 400 })
    }
    const signal = AbortSignal.any([lifetime, AbortSignal.timeout(60_000), ...(init.signal ? [init.signal] : [])])
    const reader = new Request(url, { ...init, signal }).body?.getReader()
    if (!reader) return new Response(null, { status: 400 })
    const cancel = () => { void reader.cancel().catch(() => undefined) }
    signal.addEventListener('abort', cancel, { once: true })
    let size = 0
    let binary = ''
    try {
      for (;;) {
        signal.throwIfAborted()
        const next = await reader.read()
        signal.throwIfAborted()
        if (next.done) break
        size += next.value.byteLength
        if (size > MAX_UPLOAD_BYTES) return new Response(null, { status: 413 })
        for (let i = 0; i < next.value.length; i += 0x8000) {
          binary += String.fromCharCode(...next.value.subarray(i, i + 0x8000))
        }
      }
    } finally {
      signal.removeEventListener('abort', cancel)
      cancel()
      reader.releaseLock()
    }
    const result = await gateway.call<{ status: number; json: unknown }>('remoteUploads/upload', { args: {
      endpoint: mediaType === null ? 'file' : 'image',
      payload: { sessionId, data: btoa(binary), ...(name === null ? {} : { name }), ...(mediaType === null ? {} : { mediaType }) },
    } }, signal)
    return Response.json(result.json, { status: result.status })
  }
}
