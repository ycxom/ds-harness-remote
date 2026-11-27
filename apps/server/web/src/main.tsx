import { createRoot } from 'react-dom/client'
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { ConfigProvider, Layout, theme as antdTheme } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import { ThemeProvider, useColorTheme } from './theme'
import { LoginPanel } from './LoginPanel'
import { DevicesPage } from './DevicesPage'
import { QrApprovePage } from './QrApprovePage'
import { HomePage } from './HomePage'
import { api, RequestError, type Account } from './api'
import 'antd/dist/reset.css'
import './upstream.css'
import './selfhost.css'

const RemoteHostPage = lazy(() => import('./RemoteHostPage').then(module => ({ default: module.RemoteHostPage })))

export function navigate(path: string) {
  if (window.location.pathname !== path) window.history.pushState({}, '', path)
  window.dispatchEvent(new PopStateEvent('popstate'))
}

function authDestination(location: URL) {
  const next = location.searchParams.get('next')
  if (!next?.startsWith('/')) return
  try {
    const target = new URL(next, location.origin)
    if (target.origin !== location.origin || target.pathname.startsWith('//')) return
    if (target.pathname === '/app/login' || target.pathname === '/app/register') return
    return `${target.pathname}${target.search}${target.hash}`
  } catch { return }
}

function App() {
  const { colorTheme } = useColorTheme()
  const dark = colorTheme === 'dark'
  const [account, setAccount] = useState<Account | null>()
  const [error, setError] = useState<string>()
  const [location, setLocation] = useState(() => new URL(window.location.href))
  const path = location.pathname
  const registration = path === '/app/register'
  const next = authDestination(location)
  const destination = next ?? '/app/remote'
  const alternateHref = `${registration ? '/app/login' : '/app/register'}${next ? `?next=${encodeURIComponent(next)}` : ''}`
  // Update route and authentication state in the same React render.
  const justLoggedIn = useRef(false)
  const go = useCallback((next: string, replace = false) => {
    const target = new URL(next, window.location.origin)
    if (window.location.href !== target.href) {
      if (replace) window.history.replaceState({}, '', target.href)
      else window.history.pushState({}, '', target.href)
    }
    setLocation(target)
  }, [])
  const signedOut = useCallback(() => { setAccount(null); go('/') }, [go])
  useEffect(() => {
    const onPopState = () => setLocation(new URL(window.location.href))
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])
  useEffect(() => {
    api<Account>('/auth/me').then(setAccount).catch(err => {
      if (!(err instanceof RequestError && err.status === 401)) setError(err instanceof Error ? err.message : '无法连接服务。')
      setAccount(null)
    })
  }, [])
  // These Ant Design tokens are retained from the upstream App.tsx ConfigProvider.
  const qrId = /^\/app\/qr\/([A-Za-z0-9]{16,64})$/.exec(path)?.[1]
  const hostId = /^\/app\/remote\/host\/([A-Za-z0-9_-]+)$/.exec(path)?.[1]
  const requiresLogin = path === '/app/remote' || hostId !== undefined || qrId !== undefined
  const loginForRoute = useCallback(() => {
    setAccount(null)
    go(`/app/login?next=${encodeURIComponent(`${location.pathname}${location.search}${location.hash}`)}`)
  }, [go, location])
  useEffect(() => {
    if (justLoggedIn.current) { justLoggedIn.current = false; return }
    if (account === null && requiresLogin) loginForRoute()
    if (account && registration) go(destination, true)
  }, [account, requiresLogin, loginForRoute, registration, destination, go])
  const finishAuth = useCallback((profile: Account) => {
    justLoggedIn.current = true
    setAccount(profile)
    go(destination, registration)
  }, [destination, go, registration])
  const content = account === undefined || (account && registration)
    ? <div className="route-loading auth-route-loading" role="status">正在检查登录状态…</div>
    : path === '/app/remote' && account
      ? <DevicesPage account={account.account} onSignedOut={signedOut} />
      : hostId !== undefined && account
        ? <Suspense fallback={<div className="route-loading" role="status">正在加载 Web 控制…</div>}>
          <RemoteHostPage key={hostId} hostId={hostId} onSignedOut={loginForRoute} />
        </Suspense>
        : qrId !== undefined && account
          ? <QrApprovePage account={account.account} qrId={qrId} onSignedOut={loginForRoute} />
          : path === '/app/login' || registration
            ? <LoginPanel key={path} registration={registration} alternateHref={alternateHref} onAuthSuccess={finishAuth} initialError={error} />
            : <HomePage />
  return <ConfigProvider locale={zhCN} theme={{
    algorithm: dark ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: '#1677ff', colorInfo: '#1677ff', colorSuccess: dark ? '#49aa68' : '#16a34a', colorWarning: dark ? '#d89614' : '#d97706', colorError: dark ? '#ff7875' : '#cf222e',
      colorBgLayout: dark ? '#111318' : '#f5f5f7', colorBgContainer: dark ? '#181b22' : '#ffffff', colorBgElevated: dark ? '#20242c' : '#ffffff', colorText: dark ? '#f2f3f5' : '#1d1d1f', colorTextSecondary: dark ? '#b7bcc7' : '#6e6e73', colorTextPlaceholder: dark ? '#8d94a3' : '#6e6e73', colorBorder: dark ? '#3a404c' : '#d9e2ec', colorBorderSecondary: dark ? '#2d323c' : '#e8e8ed', borderRadius: 6, borderRadiusLG: 8, controlHeight: 40, fontSize: 15, wireframe: false,
    }, components: { Button: { primaryShadow: 'none' }, Table: { headerBg: dark ? '#20242c' : '#f7f7f8', headerColor: dark ? '#c8cdd6' : '#4b5563' } },
  }}><Layout className={account && (path === '/app/remote' || hostId !== undefined) ? 'app-shell product-shell' : 'app-shell auth-shell'}>
    {content}
  </Layout></ConfigProvider>
}
createRoot(document.getElementById('root')!).render(<ThemeProvider><App /></ThemeProvider>)
