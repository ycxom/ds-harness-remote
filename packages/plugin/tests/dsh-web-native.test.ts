import { DSH_WEB_NATIVE_CHUNK_BYTES, DSH_WEB_NATIVE_MAX_ASSET_BYTES } from '@dsh-remote/protocol'
import { describe, expect, it, vi } from 'vitest'
import { DshWebNativePeer } from '../src/dsh-web-native.js'

function fixture() {
  const scope = { principal: { kind: 'owner' } }
  const readResource = vi.fn<(request: Request, peer: unknown) => Promise<Response>>()
  const resources = { collectIndexInjections: () => [], readResource }
  const peer = new DshWebNativePeer(scope, () => resources, () => '1.2.3')
  return { peer, scope, resources, readResource }
}

describe('native DSH Web resource RPC', () => {
  it('reads the stock index for the connection peer and leaves injections intact', async () => {
    const { peer, scope, readResource } = fixture()
    const html = '<html><script>globalThis.__DSH_BOOT__ = {}</script></html>'
    readResource.mockResolvedValueOnce(new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8' } }))
    expect(peer.available()).toBe(true)
    await expect(peer.boot()).resolves.toEqual({ html, harnessVersion: '1.2.3' })
    expect(readResource).toHaveBeenCalledOnce()
    const [request, peerArg] = readResource.mock.calls[0]!
    expect(peerArg).toBe(scope)
    expect(request.method).toBe('GET')
    expect(new URL(request.url).pathname).toBe('/')
    const header = vi.fn()
    request.headers.forEach(header)
    expect(header).not.toHaveBeenCalled()
    expect(new DshWebNativePeer(undefined, () => undefined, () => undefined).available()).toBe(false)
  })

  it('bounds paths before reading and preserves module combos and binary MIME', async () => {
    const { peer, readResource } = fixture()
    for (const path of ['//evil.invalid/assets/test.js', '/api/session', '/assets/../api/x', '/assets/%2e%2e/api/x',
      '/assets/%252e%252e/api/x', '/plugins/a%2f..%2fsecret', '/plugins/a%5cx', '/assets/COM1.js', '/assets/a:b',
      '/assets/a.js%2emap?v=1', '/plugins/??@dsh/test/client.js.map&rev=1', '/assets/test.js#bad']) {
      await expect(peer.asset({ path })).rejects.toMatchObject({ code: 'INVALID_PARAMS' })
    }
    expect(readResource).not.toHaveBeenCalled()
    const bytes = Uint8Array.of(0, 255, 127)
    for (const path of ['/plugins/??@dsh/test/client.js&rev=1', '/icon-512.png']) {
      readResource.mockResolvedValueOnce(new Response(bytes, { headers: { 'content-type': 'image/png' } }))
      await expect(peer.asset({ path })).resolves.toMatchObject({ contentType: 'image/png', size: 3, base64: 'AP9/' })
      expect(readResource.mock.lastCall?.[0].url).toBe('https://dsh-native.invalid' + path)
    }
    readResource.mockResolvedValueOnce(new Response('blocked', { status: 403 }))
    await expect(peer.asset({ path: '/assets/test.js' })).rejects.toMatchObject({ code: 'FORBIDDEN' })
    readResource.mockResolvedValueOnce(new Response('HTML', { headers: { 'content-type': 'text/html' } }))
    await expect(peer.asset({ path: '/assets/test.js' })).rejects.toMatchObject({ code: 'NOT_FOUND' })
  })

  it('binds each continuation to the connection, MIME, bytes, and path', async () => {
    const { peer, scope, resources, readResource } = fixture()
    const path = '/assets/test.js'
    const bytes = new Uint8Array(DSH_WEB_NATIVE_CHUNK_BYTES + 1).fill(13)
    const fetchBytes = (contentType: string) => new Response(bytes, { headers: { 'content-type': contentType } })
    readResource.mockImplementation(async () => fetchBytes('text/javascript'))
    const first = await peer.asset({ path })
    expect(first.size).toBe(bytes.length)
    expect(Buffer.from(first.base64, 'base64')).toEqual(Buffer.from(bytes.subarray(0, DSH_WEB_NATIVE_CHUNK_BYTES)))
    const continuation = { offset: DSH_WEB_NATIVE_CHUNK_BYTES, revision: first.revision }
    await expect(peer.asset({ path, ...continuation })).resolves.toMatchObject({ base64: 'DQ==' })
    const other = new DshWebNativePeer(scope, () => resources, () => undefined)
    await expect(other.asset({ path, ...continuation })).rejects.toMatchObject({ code: 'INVALID_PARAMS' })
    await expect(peer.asset({ path: '/assets/other.js', ...continuation })).rejects.toMatchObject({ code: 'INVALID_PARAMS' })
    readResource.mockResolvedValueOnce(fetchBytes('text/css'))
    await expect(peer.asset({ path, ...continuation })).rejects.toMatchObject({ code: 'INVALID_PARAMS' })
    bytes[0] = 88
    await expect(peer.asset({ path, ...continuation })).rejects.toMatchObject({ code: 'INVALID_PARAMS' })
  })

  it('rejects oversized streams, limits pending reads, and cancels them on disconnect', async () => {
    const { peer, readResource } = fixture()
    const request = { path: '/assets/test.js' }
    const oversize = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new Uint8Array(DSH_WEB_NATIVE_MAX_ASSET_BYTES + 1)) },
    })
    readResource.mockResolvedValueOnce(new Response(oversize))
    await expect(peer.asset(request)).rejects.toMatchObject({ code: 'PAYLOAD_TOO_LARGE' })

    const cancel = vi.fn()
    readResource.mockImplementation(async () => new Response(new ReadableStream({ cancel })))
    const pending = Promise.allSettled(Array.from({ length: 8 }, () => peer.asset(request)))
    await expect(peer.asset(request)).rejects.toMatchObject({ code: 'RATE_LIMITED' })
    peer.dispose()
    expect(peer.available()).toBe(false)
    expect((await pending).every(result => result.status === 'rejected')).toBe(true)
    expect(cancel).toHaveBeenCalledTimes(8)
  })
})
