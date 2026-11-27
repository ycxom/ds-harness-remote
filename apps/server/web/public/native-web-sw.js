/* The unique launch origin has a trusted landing document and one stock DSH iframe. */
const SHELL_PATH = /^\/__dsh_native_[a-f0-9-]{36}\.html$/u
const ROOT_ASSETS = new Set([
  '/manifest.webmanifest', '/favicon.svg', '/favicon-dark.svg', '/apple-touch-icon.png',
  '/icon-192.png', '/icon-512.png', '/icon-maskable-512.png',
])
// Stock DSH evaluates its plugin factories and supplies a same-origin <base>.
const SHELL_CSP = [
  "default-src 'none'", "script-src 'self' 'unsafe-inline' 'unsafe-eval'", "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:", "font-src 'self' data:", "media-src 'self' data: blob:",
  "connect-src 'self'", "manifest-src 'self'", 'worker-src blob:',
  "frame-src 'none'", "frame-ancestors 'self'", "base-uri 'self'", "form-action 'none'",
  'sandbox allow-scripts allow-same-origin allow-downloads',
].join('; ')
const SAFE_HEADERS = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' }

self.addEventListener('install', event => event.waitUntil(self.skipWaiting()))
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()))

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url)
  if (url.origin === self.location.origin && SHELL_PATH.test(url.pathname)) {
    event.respondWith(serveShell(event, url))
  } else if (event.clientId) {
    event.respondWith(serveRequest(event, url))
  }
})

async function serveShell(event, url) {
  if (event.request.method !== 'GET' || event.request.destination !== 'iframe' || !event.resultingClientId || url.search) {
    return unavailable()
  }
  const result = await fromLanding(url.pathname, event.resultingClientId, url.pathname, 10_000)
  if (typeof result?.html !== 'string') return unavailable()
  return new Response(result.html, { headers: {
    ...SAFE_HEADERS, 'Content-Type': 'text/html; charset=UTF-8', 'Content-Security-Policy': SHELL_CSP,
  } })
}

async function serveRequest(event, url) {
  const client = await self.clients.get(event.clientId)
  const framePath = client && new URL(client.url).pathname
  if (!framePath || !SHELL_PATH.test(framePath)) return fetch(event.request)
  if (url.origin !== self.location.origin || event.request.method !== 'GET' || event.request.mode === 'navigate'
    || !(ROOT_ASSETS.has(url.pathname) || url.pathname.startsWith('/assets/') || url.pathname.startsWith('/plugins/'))) {
    return unavailable()
  }
  const result = await fromLanding(framePath, event.clientId, url.pathname + url.search, 120_000)
  if (!(result?.bytes instanceof ArrayBuffer) || typeof result.contentType !== 'string'
    || /^\s*(?:text\/html|application\/xhtml\+xml)(?:\s*;|\s*$)/iu.test(result.contentType)) {
    return unavailable()
  }
  return new Response(result.bytes, { headers: {
    ...SAFE_HEADERS, 'Content-Type': result.contentType,
    'Content-Security-Policy': "default-src 'none'; sandbox",
  } })
}

async function fromLanding(framePath, clientId, path, timeoutMs) {
  // Re-discover the landing page after every worker restart. Only its in-memory
  // frame ID and the browser's navigation client ID authorize resource reads.
  const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true })
  const landing = clients.find(client => client.frameType === 'top-level' && new URL(client.url).pathname === '/native-web')
  if (!landing) return null
  const { port1, port2 } = new MessageChannel()
  return new Promise(resolve => {
    const finish = value => {
      clearTimeout(timeout)
      port1.close()
      resolve(value)
    }
    const timeout = setTimeout(() => finish(null), timeoutMs)
    port1.onmessage = event => finish(event.data)
    try {
      landing.postMessage({ kind: 'dsh-native-resource', framePath, clientId, path }, [port2])
    } catch {
      port2.close()
      finish(null)
    }
  })
}

function unavailable() {
  return new Response(null, { status: 404, headers: SAFE_HEADERS })
}
